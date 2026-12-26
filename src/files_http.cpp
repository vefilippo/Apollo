/**
 * @file src/files_http.cpp
 * @brief Definitions for the /files/v1/ requests.
 */
// standard includes
#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <deque>
#include <format>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <tuple>

// lib includes
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <nlohmann/json.hpp>

// local includes
#include "files_http.h"
#include "logging.h"

#ifdef _WIN32
  #include "platform/windows/files.h"
#endif

using namespace std::literals;

namespace files {
  using json = nlohmann::json;

  answer_t fail(error_e error) {
    return {status(error), json {{"error", kind(error)}}.dump()};
  }

  /// Same answer as for a connection whose certificate isn't known.
  answer_t not_paired(const std::string &path) {
    boost::property_tree::ptree tree;
    tree.put("root.<xmlattr>.status_code", 401);
    tree.put("root.<xmlattr>.query", path);
    tree.put("root.<xmlattr>.status_message", "The client is not authorized. Certificate verification failed.");
    std::ostringstream data;
    boost::property_tree::write_xml(data, tree);
    return {200, data.str(), "application/xml", true};
  }

  namespace {
    /// Far more than the longest path needs, even with every character escaped.
    constexpr std::size_t MAX_JSON = 512 * 1024;
    constexpr std::size_t MAX_KEY = 256;
    constexpr std::uint64_t MAX_NUMBER = std::numeric_limits<std::int64_t>::max();

    /// Text from a client, safe to put on one log line.
    std::string printable(std::string_view text) {
      std::string out {text.substr(0, 1024)};
      for (auto &c : out) {
        if ((unsigned char) c < 0x20 || c == 0x7F) {
          c = '?';
        }
      }
      return out;
    }

    std::string_view action_name(route_e route) {
      switch (route) {
        using enum route_e;
        case info:
          return "info"sv;
        case places:
          return "places"sv;
        case list:
          return "list"sv;
        case stat:
          return "stat"sv;
        case read:
          return "download"sv;
        case upload_cancel:
          return "upload cancel"sv;
        case upload_start:
        case upload_chunk:
        case upload_finish:
          break;
      }
      return "upload"sv;
    }

    action_e action_of(route_e route) {
      switch (route) {
        using enum route_e;
        case places:
          return action_e::places;
        case list:
          return action_e::list;
        case stat:
          return action_e::stat;
        case read:
          return action_e::read;
        case info:
        case upload_cancel:
          return action_e::cancel;
        case upload_start:
        case upload_chunk:
        case upload_finish:
          break;
      }
      return action_e::upload;
    }

    answer_t ok(const json &body) {
      // Names on disk aren't always valid Unicode
      return {200, body.dump(-1, ' ', false, json::error_handler_t::replace)};
    }

    /// The file or folder a request is about, from the same values that the request uses.
    std::string path_for_log(route_e route, const json &body) {
      auto value = [&](const char *key) -> std::string {
        if (!body.is_object()) {
          return {};
        }
        auto it = body.find(key);
        return it != body.end() && it->is_string() ? it->get<std::string>() : std::string {};
      };

      switch (route) {
        case route_e::list:
        case route_e::stat:
        case route_e::read:
          return value("path");
        case route_e::upload_start:
          {
            auto dir = value("dir");
            return dir + (dir.ends_with('\\') ? "" : "\\") + value("name");
          }
        default:
          return {};
      }
    }

    /// Thrown for a missing or malformed value in a request.
    struct bad_request_t {};

    std::string text(const json &body, const char *key) {
      auto it = body.find(key);
      if (it == body.end() || !it->is_string()) {
        throw bad_request_t {};
      }
      return it->get<std::string>();
    }

    std::uint64_t number(const json &body, const char *key, std::optional<std::uint64_t> missing = std::nullopt) {
      auto it = body.find(key);
      if (it == body.end() && missing) {
        return *missing;
      }
      // Parsed as unsigned only when it is a whole number without a minus sign
      if (it == body.end() || !it->is_number_unsigned() || it->get<std::uint64_t>() > MAX_NUMBER) {
        throw bad_request_t {};
      }
      return it->get<std::uint64_t>();
    }

    /// Logs how an upload ends, however that comes about.
    class logged_sink_t: public sink_t {
    public:
      logged_sink_t(sink_ptr_t sink, std::string client, std::string path, std::uint64_t size):
          sink(std::move(sink)),
          client(std::move(client)),
          path(std::move(path)),
          size(size) {
      }

      std::optional<error_e> write(std::uint64_t offset, std::string_view bytes) override {
        auto error = sink->write(offset, bytes);
        if (error) {
          write_error = error;
        }
        return error;
      }

      result_t<finished_t> finish() override {
        auto result = sink->finish();
        if (result) {
          BOOST_LOG(info) << "Files: ["sv << client << "] upload finished: \""sv << printable(result->path) << "\" ("sv << size << " bytes)"sv;
        } else {
          log(std::format("failed ({})", kind(result.error())));
        }
        return result;
      }

      void discard(end_e why) override {
        sink->discard(why);
        switch (why) {
          case end_e::cancelled:
            log("cancelled");
            break;
          case end_e::expired:
            log("abandoned");
            break;
          case end_e::stopped:
            log("stopped");
            break;
          case end_e::user_changed:
            log("stopped (another user signed in)");
            break;
          case end_e::failed:
            log(std::format("failed ({})", kind(write_error.value_or(error_e::failed))));
            break;
        }
      }

    private:
      void log(std::string_view outcome) {
        BOOST_LOG(info) << "Files: ["sv << client << "] upload "sv << outcome << ": \""sv << path << "\" ("sv << size << " bytes)"sv;
      }

      sink_ptr_t sink;
      std::string client;
      std::string path;
      std::uint64_t size;
      std::optional<error_e> write_error;
    };
  }  // namespace

  struct service_t::core_t {
    struct job_t {
      std::string client;
      std::function<answer_t()> work;
      std::mutex mutex;  ///< Guards reply
      std::function<void(answer_t)> reply;
    };

    using job_ptr_t = std::shared_ptr<job_t>;

    struct load_t {
      std::size_t requests = 0;
      std::size_t workers = 0;
    };

    struct refusal_t {
      std::string text;
      std::chrono::steady_clock::time_point logged;
      std::uint64_t more = 0;
    };

    core_t(host_t host, limits_t limits):
        host(std::move(host)),
        limits(limits) {
    }

    answer_t answer(route_e route, const request_t &request);
    answer_t handle(route_e route, const request_t &request, const client_t &client);
    void work();
    void clean();
    void run(void (core_t::*loop)());
    void release(const std::string &client, std::size_t load_t::*what);
    void log_refusal(const client_t &client, route_e route, error_e error, const std::string &path);
    void log_repeated_refusals();
    bool download_to_log(const std::string &client, const std::string &path, const std::string &tag, bool from_start);

    const host_t host;
    const limits_t limits;
    upload_registry_t uploads;

    std::mutex mutex;  ///< Guards everything up to the next one. Never held while a job or reply is destroyed.
    std::condition_variable wake;
    std::deque<job_ptr_t> waiting;
    std::vector<job_ptr_t> running;
    std::map<std::string, load_t> load;  ///< By client; only those with any
    std::size_t requests = 0;
    std::size_t working = 0;  ///< Worker threads that haven't ended
    std::size_t alive = 0;  ///< The same with the housekeeping thread
    bool stopping = false;
    bool abandoned = false;  ///< stop() has given up waiting
    bool cancelled = false;  ///< Cancelled uploads wait to be removed
#ifdef _WIN32
    std::vector<HANDLE> handles;  ///< The workers, to cancel their disk calls
    HANDLE cleaner = nullptr;  ///< The housekeeping thread
#endif

    std::mutex log_mutex;  ///< Guards what follows
    std::map<std::tuple<std::string, std::string_view, error_e>, refusal_t> refusals;
    using times_t = std::map<crypto::sha256_t, std::chrono::steady_clock::time_point>;
    static void remember(times_t &times, const crypto::sha256_t &key, std::chrono::steady_clock::time_point now);
    times_t downloads;  ///< Last read of each client, path and tag
    times_t downloads_logged;  ///< Last log line of each client and path
  };

  service_t::service_t(host_t host, limits_t limits):
      core(std::make_shared<core_t>(std::move(host), limits)) {
    core->working = limits.workers;
    core->alive = limits.workers + 1;
    for (std::size_t i = 0; i < limits.workers; ++i) {
      threads.emplace_back([core = core]() {
        core->run(&core_t::work);
      });
    }
    threads.emplace_back([core = core]() {
      core->run(&core_t::clean);
    });
  }

  service_t::~service_t() {
    stop();
  }

  std::optional<client_t> service_t::identify(const std::shared_ptr<void> &identity) const {
    auto client = core->host.client(identity);
    if (client) {
      client->name = printable(client->name);
    }
    return client;
  }

  std::shared_ptr<void> service_t::admit(const client_t &client, route_e route) {
    {
      std::lock_guard lock(core->mutex);
      auto &load = core->load[client.uuid];
      if (load.requests < core->limits.requests_per_client && core->requests < core->limits.requests) {
        ++load.requests;
        ++core->requests;
        return {core.get(), [core = core, uuid = client.uuid](void *) {
                  core->release(uuid, &core_t::load_t::requests);
                }};
      }
      if (load.requests == 0) {
        core->load.erase(client.uuid);
      }
    }
    core->log_refusal(client, route, error_e::too_many, "");
    return {};
  }

  void service_t::core_t::release(const std::string &client, std::size_t load_t::*what) {
    std::lock_guard lock(mutex);
    auto it = load.find(client);
    --(it->second.*what);
    if (what == &load_t::requests) {
      --requests;
    }
    if (it->second.requests == 0 && it->second.workers == 0) {
      load.erase(it);
    }
  }

  void service_t::post(const std::string &client, std::function<answer_t()> work, std::function<void(answer_t)> reply) {
    auto job = std::make_shared<core_t::job_t>();
    job->client = client;
    job->work = std::move(work);
    job->reply = std::move(reply);
    {
      std::lock_guard lock(core->mutex);
      if (core->stopping) {
        return;
      }
      core->waiting.push_back(std::move(job));
    }
    core->wake.notify_all();
  }

  void service_t::core_t::run(void (core_t::*loop)()) {
#ifdef _WIN32
    if (auto handle = OpenThread(THREAD_TERMINATE, FALSE, GetCurrentThreadId())) {
      std::lock_guard lock(mutex);
      if (loop == &core_t::clean) {
        cleaner = handle;
      } else {
        handles.push_back(handle);
      }
    }
#endif
    (this->*loop)();

    std::lock_guard lock(mutex);
    --alive;
    wake.notify_all();
  }

  void service_t::core_t::work() {
    std::unique_lock lock(mutex);
    while (true) {
      job_ptr_t job;
      wake.wait(lock, [&]() {
        if (stopping) {
          return true;
        }
        auto next = std::ranges::find_if(waiting, [this](const job_ptr_t &job) {
          return load[job->client].workers < limits.workers_per_client;
        });
        if (next == waiting.end()) {
          return false;
        }
        job = std::move(*next);
        waiting.erase(next);
        return true;
      });
      if (!job) {
        break;  // stopping
      }
      ++load[job->client].workers;
      running.push_back(job);
      lock.unlock();

      answer_t answer;
      try {
        answer = job->work();
      } catch (const std::exception &e) {
        BOOST_LOG(warning) << "Files: request failed: "sv << e.what();
        answer = fail(error_e::failed);
      }
      job->work = nullptr;
      // Free for the client's next request before it can know of this answer
      release(job->client, &load_t::workers);
      {
        std::lock_guard reply_lock(job->mutex);
        if (job->reply) {
          try {
            job->reply(std::move(answer));
          } catch (const std::exception &e) {
            BOOST_LOG(warning) << "Files: couldn't answer: "sv << e.what();
          }
          job->reply = nullptr;
        }
      }

      lock.lock();
      std::erase(running, job);
      wake.notify_all();
    }
    --working;
    wake.notify_all();
  }

  void service_t::core_t::clean() {
    auto next = std::chrono::steady_clock::now() + limits.housekeeping;

    std::unique_lock lock(mutex);
    while (true) {
      wake.wait_until(lock, next, [this]() {
        return stopping || cancelled;
      });
      if (stopping) {
        break;
      }
      cancelled = false;
      lock.unlock();

      auto none_left = uploads.dispose_cancelled();
      auto now = std::chrono::steady_clock::now();
      if (now >= next) {
        uploads.expire();
        log_repeated_refusals();
        next = now + limits.housekeeping;
      }

      lock.lock();
      if (!none_left) {
        // One is still being written to: look again soon
        wake.wait_for(lock, 200ms, [this]() {
          return stopping;
        });
        cancelled = true;
      }
    }

    while (!abandoned) {
      auto last = working == 0;
      lock.unlock();
      auto none_left = uploads.discard_unused();
      lock.lock();
      if (last && none_left) {
        break;
      }
      wake.wait_for(lock, 50ms);
    }
  }

  void service_t::stop() {
    if (threads.empty()) {
      return;
    }

    std::deque<core_t::job_ptr_t> dropped;
    std::unique_lock lock(core->mutex);
    core->stopping = true;
    dropped.swap(core->waiting);
    lock.unlock();
    core->wake.notify_all();
    dropped.clear();

    lock.lock();
    auto ended = [this]() {
      return core->alive == 0;
    };
    auto limit = std::chrono::steady_clock::now() + core->limits.stop_limit;
    core->wake.wait_for(lock, std::min(core->limits.stop_grace, core->limits.stop_limit), ended);
    while (!ended() && std::chrono::steady_clock::now() < limit) {
#ifdef _WIN32
      for (auto handle : core->handles) {
        CancelSynchronousIo(handle);
      }
      // This one removes the files of open uploads: only stop it when there is no time left
      if (core->cleaner && std::chrono::steady_clock::now() >= limit - core->limits.stop_limit / 5) {
        CancelSynchronousIo(core->cleaner);
      }
#endif
      core->wake.wait_for(lock, 100ms, ended);
    }

    bool all_ended = ended();
    core->abandoned = true;
    auto stuck = core->running;
#ifdef _WIN32
    for (auto handle : core->handles) {
      CloseHandle(handle);
    }
    core->handles.clear();
    if (core->cleaner) {
      CloseHandle(core->cleaner);
      core->cleaner = nullptr;
    }
#endif
    lock.unlock();

    if (!all_ended) {
      BOOST_LOG(warning) << "Files: the disk doesn't answer, not waiting for "sv << stuck.size() << " request(s)"sv;
      // The thread stays behind with only its own data. The response belongs to the web server, so it goes now.
      for (auto &job : stuck) {
        std::lock_guard reply_lock(job->mutex);
        job->reply = nullptr;
      }
    }
    for (auto &thread : threads) {
      if (all_ended) {
        thread.join();
      } else {
        thread.detach();
      }
    }
    threads.clear();
    core->log_repeated_refusals();
  }

  void service_t::core_t::log_refusal(const client_t &client, route_e route, error_e error, const std::string &path) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard lock(log_mutex);
    auto [it, added] = refusals.try_emplace({client.uuid, action_name(route), error});
    auto &refusal = it->second;
    if (!added && now - refusal.logged < limits.housekeeping) {
      ++refusal.more;
      return;
    }
    if (refusal.more > 0) {
      BOOST_LOG(info) << refusal.text << ' ' << refusal.more << " more times"sv;
    }
    refusal = {std::format("Files: [{}] {} refused ({})", client.name, action_name(route), kind(error)), now};

    // Without the rights to use files at all, what was asked for doesn't matter
    bool with_path = !path.empty() && error != error_e::disabled && error != error_e::no_permission;
    BOOST_LOG(info) << refusal.text << (with_path ? ": \"" + printable(path) + '"' : ""s);
  }

  void service_t::core_t::log_repeated_refusals() {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard lock(log_mutex);
    std::erase_if(refusals, [&](auto &item) {
      auto &refusal = item.second;
      if (refusal.more > 0) {
        BOOST_LOG(info) << refusal.text << ' ' << refusal.more << " more times"sv;
        refusal.more = 0;
        refusal.logged = now;
        return false;
      }
      return now - refusal.logged >= limits.housekeeping;
    });
  }

  namespace {
    constexpr auto REMEMBERED = 10min;
  }

  void service_t::core_t::remember(times_t &times, const crypto::sha256_t &key, std::chrono::steady_clock::time_point now) {
    constexpr std::size_t MOST = 1024;

    if (!times.contains(key) && times.size() >= MOST) {
      std::erase_if(times, [&](auto &item) {
        return now - item.second >= REMEMBERED;
      });
      if (times.size() >= MOST) {
        // Forgetting one too early only means that it is logged again
        times.erase(std::ranges::min_element(times, {}, [](auto &item) {
          return item.second;
        }));
      }
    }
    times[key] = now;
  }

  bool service_t::core_t::download_to_log(const std::string &client, const std::string &path, const std::string &tag, bool from_start) {
    auto file = client + '\0' + path;
    auto file_key = crypto::hash(file);
    auto read_key = crypto::hash(file + '\0' + tag);
    auto now = std::chrono::steady_clock::now();
    auto within = [now](const times_t &times, const crypto::sha256_t &key, auto time) {
      auto it = times.find(key);
      return it != times.end() && now - it->second < time;
    };

    std::lock_guard lock(log_mutex);
    bool first = !within(downloads, read_key, REMEMBERED);
    bool again = from_start && !within(downloads_logged, file_key, limits.download_logged);
    remember(downloads, read_key, now);
    if (!first && !again) {
      return false;
    }
    remember(downloads_logged, file_key, now);
    return true;
  }

  void hold_until_sent(std::ostream &response, std::shared_ptr<void> held) {
    static const int index = std::ios_base::xalloc();
    using held_t = std::shared_ptr<void>;

    response.pword(index) = new held_t(std::move(held));
    // The server keeps the response until it is sent, and gives no other sign when it is dropped
    response.register_callback(
      [](std::ios_base::event event, std::ios_base &stream, int index) {
        if (event == std::ios_base::erase_event) {
          delete static_cast<held_t *>(stream.pword(index));
          stream.pword(index) = nullptr;
        }
      },
      index
    );
  }

  answer_t service_t::answer(route_e route, const request_t &request) {
    return core->answer(route, request);
  }

  std::function<answer_t(route_e, const request_t &)> service_t::answerer() const {
    return [core = core](route_e route, const request_t &request) {
      return core->answer(route, request);
    };
  }

  answer_t service_t::core_t::answer(route_e route, const request_t &request) {
    try {
      auto client = host.client(request.identity);
      if (!client) {
        return not_paired(request.path);
      }
      client->name = printable(client->name);
      return handle(route, request, *client);
    } catch (const bad_request_t &) {
      return fail(error_e::bad_request);
    } catch (const std::exception &e) {
      BOOST_LOG(warning) << "Files: "sv << action_name(route) << " failed: "sv << e.what();
      return fail(error_e::failed);
    }
  }

  answer_t service_t::core_t::handle(route_e route, const request_t &request, const client_t &client) {
    if (route == route_e::info) {
      using crypto::PERM;
      bool view = !!(client.perm & PERM::_allow_view);
      return ok({
        {"version", 1},
        {"enabled", host.enabled()},
        {"streaming", host.streaming(client.uuid)},
        {"can_upload", view && !!(client.perm & PERM::file_upload)},
        {"can_download", view && !!(client.perm & PERM::file_dwnload)},
        {"max_chunk", MAX_CHUNK},
      });
    }

    json body;
    if (route != route_e::upload_chunk && request.body.size() <= MAX_JSON) {
      body = json::parse(request.body, nullptr, false);
    }
    auto path = path_for_log(route, body);

    auto refuse = [&](error_e error) {
      log_refusal(client, route, error, path);
      return fail(error);
    };

    // Permission and stream are looked up now, not when the connection was made
    auto action = action_of(route);
    if (auto error = check(action, host.enabled(), client.perm, host.streaming(client.uuid))) {
      return refuse(*error);
    }
    std::unique_ptr<user_files_t> user;
    if (action != action_e::cancel) {
      auto found = host.user();
      if (!found) {
        return refuse(found.error());
      }
      user = std::move(*found);
    }

    if (route != route_e::upload_chunk && !body.is_object()) {
      return fail(error_e::bad_request);
    }

    switch (route) {
      case route_e::info:
        break;  // answered above

      case route_e::places:
        {
          auto places = user->places();
          if (!places) {
            return refuse(places.error());
          }
          auto list = json::array();
          for (auto &place : *places) {
            list.push_back({{"kind", place.kind}, {"path", place.path}, {"label", place.label}});
          }
          return ok({{"places", list}});
        }

      case route_e::list:
        {
          auto folder = text(body, "path");
          auto offset = number(body, "offset", 0);
          auto limit = number(body, "limit", MAX_LIST);
          if (limit == 0 || limit > MAX_LIST) {
            return fail(error_e::bad_request);
          }
          auto listing = valid_path(folder) ? user->list(folder, offset, limit) : std::unexpected(error_e::bad_path);
          if (!listing) {
            return refuse(listing.error());
          }
          BOOST_LOG(debug) << "Files: ["sv << client.name << "] list: \""sv << printable(path) << '"';
          auto entries = json::array();
          for (auto &entry : listing->entries) {
            entries.push_back({{"name", entry.name}, {"dir", entry.dir}, {"size", entry.size}, {"modified", entry.modified}, {"hidden", entry.hidden}});
          }
          return ok({
            {"path", folder},
            {"parent", listing->parent ? json(*listing->parent) : json()},
            {"total", listing->total},
            {"entries", entries},
          });
        }

      case route_e::stat:
        {
          auto file = text(body, "path");
          auto stat = valid_path(file) ? user->stat(file) : std::unexpected(error_e::bad_path);
          if (!stat) {
            return refuse(stat.error());
          }
          return ok({{"name", stat->name}, {"size", stat->size}, {"tag", stat->tag}});
        }

      case route_e::read:
        {
          auto file = text(body, "path");
          auto tag = text(body, "tag");
          auto offset = number(body, "offset");
          auto length = number(body, "length");
          if (length > MAX_CHUNK) {
            return fail(error_e::bad_request);
          }
          auto piece = valid_path(file) ? user->read(file, tag, offset, length) : std::unexpected(error_e::bad_path);
          if (!piece) {
            return refuse(piece.error());
          }
          if (download_to_log(client.uuid, file, tag, offset == 0)) {
            BOOST_LOG(info) << "Files: ["sv << client.name << "] download started: \""sv << printable(file) << "\" ("sv << piece->file_size << " bytes)"sv;
          }
          return {200, std::move(piece->bytes), "application/octet-stream"};
        }

      case route_e::upload_start:
        {
          auto key = text(body, "key");
          auto dir = text(body, "dir");
          auto name = text(body, "name");
          auto size = number(body, "size");
          if (key.empty() || key.size() > MAX_KEY) {
            return fail(error_e::bad_request);
          }
          if (!valid_path(dir) || !valid_name(name)) {
            return refuse(error_e::bad_path);
          }
          auto id = uploads.start(client.uuid, {key, dir, name, size, user->id()}, [&](const std::string &id) -> result_t<sink_ptr_t> {
            auto sink = user->open_upload(dir, name, size, id);
            if (!sink) {
              return sink;
            }
            return std::make_unique<logged_sink_t>(std::move(*sink), client.name, printable(path), size);
          });
          if (!id) {
            return refuse(id.error());
          }
          return ok({{"id", *id}});
        }

      case route_e::upload_chunk:
        {
          auto query = SimpleWeb::QueryString::parse(request.query);
          auto id = query.find("id");
          auto offset_text = query.find("offset");
          if (id == query.end() || offset_text == query.end()) {
            return fail(error_e::bad_request);
          }
          std::uint64_t offset;
          auto &digits = offset_text->second;
          auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), offset);
          if (error != std::errc {} || end != digits.data() + digits.size() || offset > MAX_NUMBER) {
            return fail(error_e::bad_request);
          }

          auto received = uploads.chunk(client.uuid, id->second, user->id(), offset, request.body);
          if (!received) {
            if (received.error().error == error_e::bad_offset) {
              return {status(error_e::bad_offset), json {{"error", kind(error_e::bad_offset)}, {"received", received.error().received}}.dump()};
            }
            return fail(received.error().error);  // a failed write was logged by the sink
          }
          return ok({{"received", *received}});
        }

      case route_e::upload_finish:
        {
          auto result = uploads.finish(client.uuid, text(body, "id"), user->id());
          if (!result) {
            return fail(result.error());
          }
          return ok({{"name", result->name}, {"path", result->path}});
        }

      case route_e::upload_cancel:
        uploads.cancel(client.uuid, text(body, "id"));
        {
          // The file is removed by the housekeeping thread, so this answers even if the disk doesn't
          std::lock_guard lock(mutex);
          cancelled = true;
        }
        wake.notify_all();
        return ok(json::object());
    }
    return fail(error_e::failed);
  }

#ifdef _WIN32
  namespace {
    class console_user_files_t: public user_files_t {
    public:
      console_user_files_t(platf::files::user_token_t token, std::string user):
          token(std::move(token)),
          user(std::move(user)) {
      }

      std::string id() override {
        return user;
      }

      result_t<std::vector<place_t>> places() override {
        return platf::files::places(token);
      }

      result_t<listing_t> list(const std::string &path, std::uint64_t offset, std::uint64_t limit) override {
        return platf::files::list(token, path, offset, limit);
      }

      result_t<stat_t> stat(const std::string &path) override {
        return platf::files::stat(token, path);
      }

      result_t<piece_t> read(const std::string &path, const std::string &tag, std::uint64_t offset, std::uint64_t length) override {
        return platf::files::read(token, path, tag, offset, length);
      }

      result_t<sink_ptr_t> open_upload(const std::string &dir, const std::string &name, std::uint64_t size, const std::string &id) override {
        return platf::files::open_upload(token, dir, name, size, id);
      }

    private:
      platf::files::user_token_t token;
      std::string user;
    };
  }  // namespace

  result_t<std::unique_ptr<user_files_t>> console_user_files() {
    auto token = platf::files::console_user_token();
    if (!token) {
      return std::unexpected(token.error());
    }
    auto user = platf::files::user_id(*token);
    if (user.empty()) {
      return std::unexpected(error_e::access_denied);
    }
    return std::make_unique<console_user_files_t>(std::move(*token), std::move(user));
  }
#endif
}  // namespace files
