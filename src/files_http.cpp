/**
 * @file src/files_http.cpp
 * @brief Definitions for the /files/v1/ requests.
 */
// standard includes
#include <charconv>
#include <limits>
#include <sstream>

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
  namespace {
    using json = nlohmann::json;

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

  service_t::service_t(host_t host, std::size_t threads):
      host(std::move(host)) {
    for (std::size_t i = 0; i < threads; ++i) {
      workers.emplace_back(&service_t::work, this);
    }
    cleaner = std::thread {[this]() {
      std::unique_lock lock(mutex);
      while (!wake.wait_for(lock, 1min, [this]() {
        return stopping;
      })) {
        lock.unlock();
        uploads.expire();
        lock.lock();
      }
    }};
  }

  service_t::~service_t() {
    stop();
  }

  void service_t::post(std::function<void()> job) {
    {
      std::lock_guard lock(mutex);
      if (stopping) {
        return;
      }
      jobs.push_back(std::move(job));
    }
    // The cleaner waits on the same condition
    wake.notify_all();
  }

  void service_t::work() {
    while (true) {
      std::function<void()> job;
      {
        std::unique_lock lock(mutex);
        wake.wait(lock, [this]() {
          return stopping || !jobs.empty();
        });
        if (stopping) {
          return;
        }
        job = std::move(jobs.front());
        jobs.pop_front();
      }
      try {
        job();
      } catch (const std::exception &e) {
        BOOST_LOG(warning) << "Files: request failed: "sv << e.what();
      }
    }
  }

  void service_t::stop() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
    }
    wake.notify_all();
    for (auto &worker : workers) {
      if (worker.joinable()) {
        worker.join();
      }
    }
    if (cleaner.joinable()) {
      cleaner.join();
    }
    jobs.clear();
    uploads.discard_all();
  }

  answer_t service_t::answer(route_e route, const request_t &request) {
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

  answer_t service_t::handle(route_e route, const request_t &request, const client_t &client) {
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
    std::string path;  // for the log
    if (route != route_e::upload_chunk && request.body.size() <= MAX_JSON) {
      body = json::parse(request.body, nullptr, false);
      if (body.is_object()) {
        for (auto key : {"path", "dir"}) {
          if (auto it = body.find(key); it != body.end() && it->is_string()) {
            path = printable(it->get_ref<const std::string &>());
          }
        }
        if (auto it = body.find("name"); it != body.end() && it->is_string()) {
          path += '\\' + printable(it->get_ref<const std::string &>());
        }
      }
    }

    auto refuse = [&](error_e error) {
      BOOST_LOG(info) << "Files: ["sv << client.name << "] "sv << action_name(route) << " refused ("sv << kind(error) << ")"sv << (path.empty() ? ""s : ": \"" + path + '"');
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
          BOOST_LOG(debug) << "Files: ["sv << client.name << "] list: \""sv << path << '"';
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
          if (offset == 0) {
            BOOST_LOG(info) << "Files: ["sv << client.name << "] download started: \""sv << path << "\" ("sv << piece->file_size << " bytes)"sv;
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
          auto id = uploads.start(client.uuid, key, size, [&](const std::string &id) -> result_t<sink_ptr_t> {
            auto sink = user->open_upload(dir, name, size, id);
            if (!sink) {
              return sink;
            }
            return std::make_unique<logged_sink_t>(std::move(*sink), client.name, path, size);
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

          auto received = uploads.chunk(client.uuid, id->second, offset, request.body);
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
          auto result = uploads.finish(client.uuid, text(body, "id"));
          if (!result) {
            return fail(result.error());
          }
          return ok({{"name", result->name}, {"path", result->path}});
        }

      case route_e::upload_cancel:
        uploads.cancel(client.uuid, text(body, "id"));
        return ok(json::object());
    }
    return fail(error_e::failed);
  }

#ifdef _WIN32
  namespace {
    class console_user_files_t: public user_files_t {
    public:
      explicit console_user_files_t(platf::files::user_token_t token):
          token(std::move(token)) {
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
    };
  }  // namespace

  result_t<std::unique_ptr<user_files_t>> console_user_files() {
    auto token = platf::files::console_user_token();
    if (!token) {
      return std::unexpected(token.error());
    }
    return std::make_unique<console_user_files_t>(std::move(*token));
  }
#endif
}  // namespace files
