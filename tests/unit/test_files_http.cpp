/**
 * @file tests/unit/test_files_http.cpp
 * @brief Tests for the /files/v1/ requests, through a real web server with a fake disk.
 */
#include "../tests_common.h"
#include "../tests_log_checker.h"

// standard includes
#include <atomic>
#include <functional>
#include <map>
#include <thread>

// lib includes
#include <boost/asio.hpp>
#include <nlohmann/json.hpp>

// local includes
#include <src/files_http.h>

using namespace std::literals;
using crypto::PERM;
using files::error_e;
using json = nlohmann::json;
namespace asio = boost::asio;

namespace {
  constexpr auto LOG_FILE = "test_sunshine.log";

  /// What the fake host and disk do; changed by the tests while the server runs.
  struct world_t {
    std::mutex mutex;
    std::atomic<bool> paired = true;
    std::atomic<bool> enabled = true;
    std::atomic<bool> streaming = true;
    std::atomic<PERM> perm = PERM::_all;
    std::optional<error_e> user_error;
    std::optional<error_e> error;  ///< Every file operation fails with this
    std::map<std::string, std::string> files;  ///< By path
    std::atomic<int> open_sinks = 0;
    std::atomic<int> discarded = 0;
    std::atomic<int> calls = 0;  ///< How often the disk was used
    std::atomic<int> read_delay_ms = 0;
    std::uint64_t list_offset = 0;
    std::uint64_t list_limit = 0;
    std::string client = "client-uuid";
    std::string user = "me";
    std::function<void()> on_discard;
  };

  class fake_sink_t: public files::sink_t {
  public:
    fake_sink_t(world_t &world, std::string dir, std::string name):
        world(world),
        dir(std::move(dir)),
        name(std::move(name)) {
      ++world.open_sinks;
    }

    ~fake_sink_t() override {
      --world.open_sinks;
    }

    std::optional<error_e> write(std::uint64_t, std::string_view bytes) override {
      std::lock_guard lock(world.mutex);
      if (world.error) {
        return world.error;
      }
      content += bytes;
      return std::nullopt;
    }

    files::result_t<files::finished_t> finish() override {
      std::lock_guard lock(world.mutex);
      auto used = name;
      for (int n = 1; world.files.contains(dir + '\\' + used); ++n) {
        used = files::numbered_name(name, n);
      }
      world.files[dir + '\\' + used] = content;
      return files::finished_t {used, dir + '\\' + used};
    }

    void discard(files::end_e) override {
      if (world.on_discard) {
        world.on_discard();
      }
      ++world.discarded;
    }

  private:
    world_t &world;
    std::string dir;
    std::string name;
    std::string content;
  };

  class fake_files_t: public files::user_files_t {
  public:
    explicit fake_files_t(world_t &world):
        world(world) {
    }

    std::string id() override {
      std::lock_guard lock(world.mutex);
      return world.user;
    }

    files::result_t<std::vector<files::place_t>> places() override {
      if (auto error = use()) {
        return std::unexpected(*error);
      }
      return std::vector<files::place_t> {{"desktop", "C:\\Users\\x\\Desktop", "Desktop"}, {"drive", "C:\\", "C:"}};
    }

    files::result_t<files::listing_t> list(const std::string &path, std::uint64_t offset, std::uint64_t limit) override {
      if (auto error = use()) {
        return std::unexpected(*error);
      }
      std::lock_guard lock(world.mutex);
      world.list_offset = offset;
      world.list_limit = limit;
      files::listing_t listing;
      if (path != "C:\\") {
        listing.parent = "C:\\";
      }
      listing.total = 2;
      listing.entries = {{"sub", true, 0, 1700000000, false}, {"bad \xff.txt", false, 0x1'0000'0001, -5, true}};
      return listing;
    }

    files::result_t<files::stat_t> stat(const std::string &path) override {
      if (auto error = use()) {
        return std::unexpected(*error);
      }
      std::lock_guard lock(world.mutex);
      auto it = world.files.find(path);
      if (it == world.files.end()) {
        return std::unexpected(error_e::not_found);
      }
      return files::stat_t {path.substr(path.rfind('\\') + 1), it->second.size(), "tag"};
    }

    files::result_t<files::piece_t> read(const std::string &path, const std::string &tag, std::uint64_t offset, std::uint64_t length) override {
      std::this_thread::sleep_for(std::chrono::milliseconds(world.read_delay_ms));
      if (auto error = use()) {
        return std::unexpected(*error);
      }
      std::lock_guard lock(world.mutex);
      if (tag != "tag") {
        return std::unexpected(error_e::changed);
      }
      auto it = world.files.find(path);
      if (it == world.files.end()) {
        return std::unexpected(error_e::not_found);
      }
      auto &content = it->second;
      return files::piece_t {offset < content.size() ? content.substr(offset, length) : "", content.size()};
    }

    files::result_t<files::sink_ptr_t> open_upload(const std::string &dir, const std::string &name, std::uint64_t, const std::string &) override {
      if (auto error = use()) {
        return std::unexpected(*error);
      }
      return std::make_unique<fake_sink_t>(world, dir, name);
    }

  private:
    std::optional<error_e> use() {
      ++world.calls;
      std::lock_guard lock(world.mutex);
      return world.error;
    }

    world_t &world;
  };

  struct reply_t {
    int status = 0;  ///< 0: closed without an answer
    std::string type;
    std::string body;

    json parsed() const {
      return json::parse(body, nullptr, false);
    }
  };

  class http_server_t: public SimpleWeb::Server<SimpleWeb::HTTP> {};

  class FilesHttp: public ::testing::Test {
  protected:
    void SetUp() override {
      service = std::make_unique<files::service_t>(files::host_t {
        [this]() {
          return world.enabled.load();
        },
        [this](const std::shared_ptr<void> &) -> std::optional<files::client_t> {
          if (!world.paired) {
            return std::nullopt;
          }
          std::lock_guard lock(world.mutex);
          return files::client_t {world.client, "Living\nroom", world.perm};
        },
        [this](const std::string &) {
          return world.streaming.load();
        },
        [this]() -> files::result_t<std::unique_ptr<files::user_files_t>> {
          std::lock_guard lock(world.mutex);
          if (world.user_error) {
            return std::unexpected(*world.user_error);
          }
          return std::make_unique<fake_files_t>(world);
        },
      }, limits());

      server.config.address = "127.0.0.1";
      server.config.port = 0;
      server.resource["^/serverinfo$"]["GET"] = [](auto response, auto) {
        response->write("hello");
      };
      files::serve(server, *service);

      std::promise<unsigned short> started;
      thread = std::thread {[&]() {
        server.start([&](unsigned short port) {
          started.set_value(port);
        });
      }};
      port = started.get_future().get();
    }

    void TearDown() override {
      server.stop();
      thread.join();
      service->stop();
      EXPECT_EQ(world.open_sinks, 0);
    }

    virtual files::limits_t limits() {
      return {};
    }

    void be_client(const std::string &uuid) {
      std::lock_guard lock(world.mutex);
      world.client = uuid;
    }

    /// Cancelled uploads are removed in the background.
    void expect_discarded(int count) {
      for (int i = 0; i < 100 && world.discarded < count; ++i) {
        std::this_thread::sleep_for(20ms);
      }
      EXPECT_EQ(world.discarded, count);
    }

    static reply_t receive(asio::ip::tcp::socket &socket) {
      reply_t reply;
      boost::system::error_code ec;
      asio::streambuf buffer;
      asio::read_until(socket, buffer, "\r\n\r\n", ec);
      if (ec) {
        return reply;
      }
      std::istream in(&buffer);
      std::string version;
      in >> version >> reply.status;
      std::string line;
      std::getline(in, line);
      std::size_t length = 0;
      while (std::getline(in, line) && line != "\r") {
        line.pop_back();
        auto colon = line.find(": ");
        auto name = line.substr(0, colon);
        if (name == "Content-Length") {
          length = std::stoull(line.substr(colon + 2));
        } else if (name == "Content-Type") {
          reply.type = line.substr(colon + 2);
        }
      }
      if (buffer.size() < length) {
        asio::read(socket, buffer, asio::transfer_exactly(length - buffer.size()), ec);
      }
      reply.body = {asio::buffers_begin(buffer.data()), asio::buffers_end(buffer.data())};
      return reply;
    }

    asio::ip::tcp::socket connect() {
      asio::ip::tcp::socket socket(io);
      socket.connect({asio::ip::make_address("127.0.0.1"), port});
      return socket;
    }

    static void send(asio::ip::tcp::socket &socket, const std::string &method, const std::string &target, std::string_view body, std::optional<std::size_t> length = std::nullopt) {
      auto head = std::format("{} {} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", method, target, length.value_or(body.size()));
      asio::write(socket, asio::buffer(head));
      boost::system::error_code ec;
      asio::write(socket, asio::buffer(body), ec);
    }

    reply_t request(const std::string &method, const std::string &target, std::string_view body = "") {
      auto socket = connect();
      send(socket, method, target, body);
      return receive(socket);
    }

    reply_t post(const std::string &action, const json &body) {
      return request("POST", "/files/v1/" + action, body.dump());
    }

    reply_t chunk(const std::string &id, std::uint64_t offset, std::string_view bytes) {
      return request("POST", std::format("/files/v1/upload/chunk?id={}&offset={}", id, offset), bytes);
    }

    std::string start(std::uint64_t size, const std::string &key = "key") {
      auto reply = post("upload/start", {{"key", key}, {"dir", "C:\\in"}, {"name", "a.txt"}, {"size", size}});
      EXPECT_EQ(reply.status, 200) << reply.body;
      return reply.parsed().value("id", "");
    }

    static void expect_error(const reply_t &reply, error_e error) {
      EXPECT_EQ(reply.status, files::status(error));
      EXPECT_EQ(reply.type, "application/json");
      EXPECT_EQ(reply.parsed(), (json {{"error", files::kind(error)}})) << reply.body;
    }

    world_t world;
    std::unique_ptr<files::service_t> service;
    http_server_t server;
    std::thread thread;
    unsigned short port = 0;
    asio::io_context io;
  };

  const json READ {{"path", "C:\\a.txt"}, {"tag", "tag"}, {"offset", 0}, {"length", 10}};
  const json START {{"key", "k"}, {"dir", "C:\\in"}, {"name", "a.txt"}, {"size", 3}};
}  // namespace

TEST_F(FilesHttp, Info) {
  auto reply = request("GET", "/files/v1/info");
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.type, "application/json");
  EXPECT_EQ(reply.parsed(), json::parse(R"({"version":1,"enabled":true,"streaming":true,"can_upload":true,"can_download":true,"max_chunk":8388608})"));

  world.enabled = false;
  world.streaming = false;
  world.perm = PERM::_default;
  world.user_error = error_e::no_user;
  reply = request("GET", "/files/v1/info");
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.parsed(), json::parse(R"({"version":1,"enabled":false,"streaming":false,"can_upload":false,"can_download":false,"max_chunk":8388608})"));

  world.perm = (PERM) ((uint32_t) PERM::file_upload | (uint32_t) PERM::launch);
  reply = request("GET", "/files/v1/info");
  EXPECT_EQ(reply.parsed()["can_upload"], true);
  EXPECT_EQ(reply.parsed()["can_download"], false);

  world.perm = PERM::_all_opeiations;  // without view, nothing is possible
  reply = request("GET", "/files/v1/info");
  EXPECT_EQ(reply.parsed()["can_upload"], false);
  EXPECT_EQ(reply.parsed()["can_download"], false);
  EXPECT_EQ(world.calls, 0);
}

TEST_F(FilesHttp, Places) {
  auto reply = post("places", json::object());
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.parsed(), json::parse(R"({"places":[{"kind":"desktop","path":"C:\\Users\\x\\Desktop","label":"Desktop"},{"kind":"drive","path":"C:\\","label":"C:"}]})"));
}

TEST_F(FilesHttp, List) {
  auto reply = post("list", {{"path", "C:\\in"}, {"offset", 3}, {"limit", 7}});
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(world.list_offset, 3);
  EXPECT_EQ(world.list_limit, 7);
  EXPECT_EQ(reply.parsed(), json::parse(R"({"path":"C:\\in","parent":"C:\\","total":2,"entries":[
    {"name":"sub","dir":true,"size":0,"modified":1700000000,"hidden":false},
    {"name":"bad \ufffd.txt","dir":false,"size":4294967297,"modified":-5,"hidden":true}]})"));

  reply = post("list", {{"path", "C:\\"}});
  EXPECT_EQ(reply.status, 200);
  EXPECT_TRUE(reply.parsed()["parent"].is_null());
  EXPECT_EQ(world.list_offset, 0);
  EXPECT_EQ(world.list_limit, 500);
}

TEST_F(FilesHttp, StatAndRead) {
  world.files["C:\\a.txt"] = "0123\0\xff"s + "6789abc";
  auto reply = post("stat", {{"path", "C:\\a.txt"}});
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.parsed(), json::parse(R"({"name":"a.txt","size":13,"tag":"tag"})"));

  reply = post("read", READ);
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.type, "application/octet-stream");
  EXPECT_EQ(reply.body, world.files["C:\\a.txt"].substr(0, 10));

  auto later = READ;
  later["offset"] = 10;
  EXPECT_EQ(post("read", later).body, "abc");
  later["offset"] = 1000;
  reply = post("read", later);
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.body, "");

  later["tag"] = "old";
  expect_error(post("read", later), error_e::changed);
}

TEST_F(FilesHttp, LargestPieces) {
  std::string big(files::MAX_CHUNK, '\0');
  for (std::size_t i = 0; i < big.size(); ++i) {
    big[i] = (char) (i * 7 + i / 256);
  }
  auto id = start(2 * big.size());
  EXPECT_EQ(chunk(id, 0, big).parsed(), (json {{"received", big.size()}}));
  EXPECT_EQ(chunk(id, big.size(), big).parsed(), (json {{"received", 2 * big.size()}}));
  EXPECT_EQ(post("upload/finish", {{"id", id}}).status, 200);
  EXPECT_TRUE(world.files["C:\\in\\a.txt"] == big + big);

  auto reply = post("read", {{"path", "C:\\in\\a.txt"}, {"tag", "tag"}, {"offset", big.size()}, {"length", big.size()}});
  EXPECT_EQ(reply.status, 200);
  EXPECT_TRUE(reply.body == big);
}

TEST_F(FilesHttp, Upload) {
  world.files["C:\\in\\a.txt"] = "already here";
  auto id = start(6);
  EXPECT_EQ(id.size(), 32);
  EXPECT_EQ(start(6), id);

  EXPECT_EQ(chunk(id, 0, "abc").parsed(), (json {{"received", 3}}));
  auto wrong = chunk(id, 0, "abc");
  EXPECT_EQ(wrong.status, 409);
  EXPECT_EQ(wrong.parsed(), (json {{"error", "bad_offset"}, {"received", 3}}));
  expect_error(post("upload/finish", {{"id", id}}), error_e::bad_request);
  EXPECT_EQ(chunk(id, 3, "def").parsed(), (json {{"received", 6}}));

  auto done = post("upload/finish", {{"id", id}});
  EXPECT_EQ(done.status, 200);
  EXPECT_EQ(done.parsed(), json::parse(R"({"name":"a (1).txt","path":"C:\\in\\a (1).txt"})"));
  EXPECT_EQ(post("upload/finish", {{"id", id}}).body, done.body);
  EXPECT_EQ(world.files["C:\\in\\a.txt"], "already here");
  EXPECT_EQ(world.files["C:\\in\\a (1).txt"], "abcdef");
  EXPECT_EQ(world.files.size(), 2);
}

TEST_F(FilesHttp, CancelUnknown) {
  auto reply = post("upload/cancel", {{"id", "nothing"}});
  EXPECT_EQ(reply.status, 200);
  EXPECT_EQ(reply.parsed(), json::object());
}

TEST_F(FilesHttp, OtherClientsUpload) {
  auto id = start(3);
  {
    std::lock_guard lock(world.mutex);
    world.client = "someone-else";
  }
  expect_error(chunk(id, 0, "abc"), error_e::not_found);
  expect_error(post("upload/finish", {{"id", id}}), error_e::not_found);
  EXPECT_EQ(post("upload/cancel", {{"id", id}}).status, 200);
  EXPECT_EQ(world.discarded, 0);
}

TEST_F(FilesHttp, ChecksInOrder) {
  const std::vector<std::tuple<std::string, std::string>> requests {
    {"places", "{}"},
    {"list", R"({"path":"C:\\"})"},
    {"stat", R"({"path":"C:\\a.txt"})"},
    {"read", READ.dump()},
    {"upload/start", START.dump()},
    {"upload/chunk?id=x&offset=0", "abc"},
    {"upload/finish", R"({"id":"x"})"},
  };
  world.files["C:\\a.txt"] = "x";

  for (auto &[action, good_body] : requests) {
    // The checks come before the body is judged, so a bad body never hides them
    for (auto &body : {good_body, "not json"s}) {
      world.enabled = false;
      world.streaming = false;
      world.perm = PERM::_no;
      world.user_error = error_e::no_user;
      auto ask = [&]() {
        return request("POST", "/files/v1/" + action, body);
      };
      expect_error(ask(), error_e::disabled);
      world.enabled = true;
      expect_error(ask(), error_e::no_permission);
      world.perm = PERM::_all;
      expect_error(ask(), error_e::not_streaming);
      world.streaming = true;
      expect_error(ask(), error_e::no_user);
      world.user_error = error_e::access_denied;
      expect_error(ask(), error_e::access_denied);
      EXPECT_EQ(world.calls, 0) << action;
    }
    world.user_error.reset();
    auto reply = request("POST", "/files/v1/" + action, good_body);
    EXPECT_EQ(reply.status, action.starts_with("upload/") && action != "upload/start" ? 404 : 200) << action;
    world.calls = 0;
  }
}

TEST_F(FilesHttp, PermissionPerAction) {
  world.files["C:\\a.txt"] = "x";
  world.perm = (PERM) ((uint32_t) PERM::view | (uint32_t) PERM::file_upload);
  EXPECT_EQ(post("places", json::object()).status, 200);
  expect_error(post("stat", {{"path", "C:\\a.txt"}}), error_e::no_permission);
  expect_error(post("read", READ), error_e::no_permission);
  EXPECT_EQ(post("upload/start", START).status, 200);

  world.perm = (PERM) ((uint32_t) PERM::view | (uint32_t) PERM::file_dwnload);
  EXPECT_EQ(post("list", {{"path", "C:\\"}}).status, 200);
  EXPECT_EQ(post("read", READ).status, 200);
  expect_error(post("upload/start", START), error_e::no_permission);
}

TEST_F(FilesHttp, NoLongerPaired) {
  world.paired = false;
  for (auto &[method, action] : std::vector<std::pair<std::string, std::string>> {{"GET", "info"}, {"POST", "places"}, {"POST", "upload/cancel"}}) {
    auto reply = request(method, "/files/v1/" + action, "{}");
    EXPECT_EQ(reply.status, 200);
    EXPECT_NE(reply.body.find("status_code=\"401\""), std::string::npos) << reply.body;
  }
}

TEST_F(FilesHttp, BadRequests) {
  auto with = [](json body, const char *key, const json &value) {
    body[key] = value;
    return body;
  };
  auto without = [](json body, const char *key) {
    body.erase(key);
    return body;
  };
  const json LIST {{"path", "C:\\"}};

  const std::vector<std::pair<std::string, std::string>> bad {
    {"list", ""},
    {"list", "{"},
    {"list", "[]"},
    {"list", "\"C:\\\\\""},
    {"list", "{\"path\":\"C:\\\\\xff\"}"},
    {"places", "not json"},
    {"list", "{}"},
    {"list", with(LIST, "path", 5).dump()},
    {"list", with(LIST, "offset", -1).dump()},
    {"list", with(LIST, "offset", "1").dump()},
    {"list", with(LIST, "offset", 1.5).dump()},
    {"list", with(LIST, "limit", 501).dump()},
    {"list", with(LIST, "limit", 0).dump()},
    {"list", R"({"path":"C:\\","offset":18446744073709551615})"},
    {"list", R"({"path":"C:\\","offset":99999999999999999999999})"},
    {"stat", "{}"},
    {"stat", with(LIST, "path", nullptr).dump()},
    {"read", with(READ, "length", files::MAX_CHUNK + 1).dump()},
    {"read", with(READ, "length", -1).dump()},
    {"read", with(READ, "offset", -1).dump()},
    {"read", without(READ, "offset").dump()},
    {"read", without(READ, "length").dump()},
    {"read", without(READ, "tag").dump()},
    {"upload/start", without(START, "key").dump()},
    {"upload/start", with(START, "key", "").dump()},
    {"upload/start", with(START, "key", std::string(5000, 'k')).dump()},
    {"upload/start", with(START, "size", -1).dump()},
    {"upload/start", with(START, "size", true).dump()},
    {"upload/start", without(START, "name").dump()},
    {"upload/start", without(START, "dir").dump()},
    {"upload/finish", "{}"},
    {"upload/cancel", "{}"},
    {"upload/cancel", "x"},
    {"upload/chunk", "abc"},
    {"upload/chunk?id=x", "abc"},
    {"upload/chunk?offset=0", "abc"},
    {"upload/chunk?id=x&offset=", "abc"},
    {"upload/chunk?id=x&offset=-1", "abc"},
    {"upload/chunk?id=x&offset=1x", "abc"},
    {"upload/chunk?id=x&offset=99999999999999999999999", "abc"},
  };
  for (auto &[action, body] : bad) {
    SCOPED_TRACE(action + " " + body.substr(0, 200));
    expect_error(request("POST", "/files/v1/" + action, body), error_e::bad_request);
  }
  EXPECT_EQ(world.calls, 0);
}

TEST_F(FilesHttp, BadPaths) {
  for (auto path : {"", "C:", "\\\\srv\\x", "\\\\?\\C:\\x", "C:\\a\\..\\b", "C:\\a.txt:s", "C:\\NUL"}) {
    expect_error(post("list", {{"path", path}}), error_e::bad_path);
    expect_error(post("stat", {{"path", path}}), error_e::bad_path);
    auto read = READ;
    read["path"] = path;
    expect_error(post("read", read), error_e::bad_path);
    auto start = START;
    start["dir"] = path;
    expect_error(post("upload/start", start), error_e::bad_path);
  }
  for (auto name : {"", "..", "a\\b", "a/b", "a:b", "CON"}) {
    auto start = START;
    start["name"] = name;
    expect_error(post("upload/start", start), error_e::bad_path);
  }
  EXPECT_EQ(world.calls, 0);
}

TEST_F(FilesHttp, DiskErrors) {
  for (auto error : {error_e::not_found, error_e::access_denied, error_e::bad_path, error_e::in_use, error_e::disk_full, error_e::failed}) {
    world.error = error;
    expect_error(post("places", json::object()), error);
    expect_error(post("list", {{"path", "C:\\"}}), error);
    expect_error(post("stat", {{"path", "C:\\a.txt"}}), error);
    expect_error(post("read", READ), error);
    expect_error(post("upload/start", START), error);
  }
}

TEST_F(FilesHttp, TooLargeAndTooMany) {
  auto id = start(100'000'000);
  expect_error(chunk(id, 0, std::string(files::MAX_CHUNK + 1, 'x')), error_e::too_large);
  for (int i = 0; i < 15; ++i) {
    start(1, std::to_string(i));
  }
  expect_error(post("upload/start", START), error_e::too_many);
}

TEST_F(FilesHttp, PermissionRemovedHalfway) {
  auto id = start(6);
  EXPECT_EQ(chunk(id, 0, "abc").status, 200);
  world.perm = PERM::_default;
  expect_error(chunk(id, 3, "def"), error_e::no_permission);
  expect_error(post("upload/finish", {{"id", id}}), error_e::no_permission);
  EXPECT_EQ(world.discarded, 0);
  EXPECT_EQ(post("upload/cancel", {{"id", id}}).status, 200);
  expect_discarded(1);
}

TEST_F(FilesHttp, StreamEndsHalfway) {
  auto id = start(6);
  EXPECT_EQ(chunk(id, 0, "abc").status, 200);
  world.streaming = false;
  expect_error(chunk(id, 3, "def"), error_e::not_streaming);

  // Back in time: continues where it was
  world.streaming = true;
  EXPECT_EQ(chunk(id, 3, "d").parsed(), (json {{"received", 4}}));

  world.streaming = false;
  world.enabled = false;
  EXPECT_EQ(post("upload/cancel", {{"id", id}}).status, 200);
  expect_discarded(1);
}

TEST_F(FilesHttp, SlowDiskDoesntBlockOthers) {
  world.files["C:\\a.txt"] = "x";
  world.read_delay_ms = 3000;
  auto slow = connect();
  send(slow, "POST", "/files/v1/read", READ.dump());
  std::this_thread::sleep_for(100ms);

  auto begin = std::chrono::steady_clock::now();
  EXPECT_EQ(request("GET", "/serverinfo").body, "hello");
  EXPECT_EQ(request("GET", "/files/v1/info").status, 200);
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 500ms);

  // Even with every worker stuck, the rest of the server answers
  std::vector<asio::ip::tcp::socket> more;
  for (int i = 0; i < 7; ++i) {
    more.push_back(connect());
    send(more.back(), "POST", "/files/v1/read", READ.dump());
  }
  std::this_thread::sleep_for(100ms);
  begin = std::chrono::steady_clock::now();
  EXPECT_EQ(request("GET", "/serverinfo").body, "hello");
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 500ms);

  EXPECT_EQ(receive(slow).body, "x");
}

TEST_F(FilesHttp, SameConnectionAgain) {
  auto socket = connect();
  for (int i = 0; i < 3; ++i) {
    send(socket, "GET", "/files/v1/info", "");
    EXPECT_EQ(receive(socket).status, 200);
    send(socket, "POST", "/files/v1/stat", "{}");
    EXPECT_EQ(receive(socket).status, 400);
  }
}

TEST_F(FilesHttp, HugeBodyRefusedWithoutReadingIt) {
  auto socket = connect();
  // Announces far too much but sends only the start: the server must give up on the header alone
  send(socket, "POST", "/files/v1/upload/chunk?id=x&offset=0", "abc", 10'000'000'000);
  auto begin = std::chrono::steady_clock::now();
  auto reply = receive(socket);
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 2s);
  EXPECT_TRUE(reply.status == 0 || reply.status == 413) << reply.status;
  EXPECT_EQ(request("GET", "/files/v1/info").status, 200);
}

TEST_F(FilesHttp, Log) {
  auto marker = std::format("log-{}", std::chrono::steady_clock::now().time_since_epoch().count());
  auto dir = "C:\\" + marker;
  auto upload = [&](const std::string &key, const std::string &name) {
    return post("upload/start", {{"key", key}, {"dir", dir}, {"name", name}, {"size", 14}}).parsed().value("id", "");
  };
  auto id = upload("1", "good.txt");
  chunk(id, 0, "SECRET-CONTENT");
  post("upload/finish", {{"id", id}});
  id = upload("2", "gone.txt");
  chunk(id, 0, "SECRET");
  post("upload/cancel", {{"id", id}});
  expect_discarded(1);
  post("read", {{"path", dir + "\\good.txt"}, {"tag", "tag"}, {"offset", 0}, {"length", 100}});
  id = upload("3", "bad.txt");
  world.error = error_e::disk_full;
  chunk(id, 0, "SECRET");
  world.error.reset();
  world.perm = PERM::_default;
  post("stat", {{"path", dir + "\\private.txt"}});
  world.perm = PERM::_all;
  post("stat", {{"path", dir + "\\refused\n[fake] line.txt"}});

  for (auto &line : {
         "Files: [Living?room] upload finished: \"" + dir + "\\good.txt\" (14 bytes)",
         "Files: [Living?room] upload cancelled: \"" + dir + "\\gone.txt\" (14 bytes)",
         "Files: [Living?room] download started: \"" + dir + "\\good.txt\" (14 bytes)",
         "Files: [Living?room] upload failed (disk_full): \"" + dir + "\\bad.txt\" (14 bytes)",
         "Files: [Living?room] stat refused (bad_path): \"" + dir + "\\refused?[fake] line.txt\"",
       }) {
    EXPECT_TRUE(log_checker::line_contains(LOG_FILE, line)) << line;
  }
  EXPECT_TRUE(log_checker::line_contains(LOG_FILE, "Files: [Living?room] stat refused (no_permission)"));
  EXPECT_FALSE(log_checker::line_contains(LOG_FILE, "private.txt"));
  EXPECT_FALSE(log_checker::line_contains(LOG_FILE, "SECRET"));
}

TEST_F(FilesHttp, StopDiscardsOpenUploads) {
  auto id = start(6);
  EXPECT_EQ(chunk(id, 0, "abc").status, 200);
  service->stop();
  EXPECT_EQ(world.discarded, 1);
  EXPECT_EQ(world.open_sinks, 0);
}

namespace {
  int lines_with(const std::string &text) {
    logging::log_flush();
    std::ifstream in(LOG_FILE);
    int count = 0;
    for (std::string line; std::getline(in, line);) {
      count += line.find(text) != line.npos;
    }
    return count;
  }

  std::string unique(const std::string &name) {
    return std::format("{}-{}", name, std::chrono::steady_clock::now().time_since_epoch().count());
  }
}  // namespace

TEST_F(FilesHttp, DownloadLogTellsTheTruth) {
  auto name = unique("real");
  auto path = "C:\\" + name;
  world.files[path] = "0123456789";
  json ask {{"path", path}, {"tag", "tag"}, {"offset", 1}, {"length", 2}, {"dir", "C:\\forged"}, {"name", "forged.txt"}};
  EXPECT_EQ(post("read", ask).body, "12");
  EXPECT_EQ(lines_with("download started: \"" + path + "\" (10 bytes)"), 1);  // not from the start, still logged
  EXPECT_EQ(lines_with("forged"), 0);
  ask["offset"] = 0;
  post("read", ask);
  ask["offset"] = 5;
  post("read", ask);
  EXPECT_EQ(lines_with(name), 1);
  ask["offset"] = 0;
  post("read", ask);  // a repeated request, not another download
  EXPECT_EQ(lines_with(name), 1);
  be_client("another");
  post("read", ask);
  EXPECT_EQ(lines_with(name), 2);
}

TEST_F(FilesHttp, SameKeyForAnotherFile) {
  EXPECT_EQ(post("upload/start", START).status, 200);
  auto other = START;
  other["name"] = "b.txt";
  expect_error(post("upload/start", other), error_e::bad_request);
}

TEST_F(FilesHttp, AnotherUserSignsIn) {
  auto id = start(6);
  EXPECT_EQ(chunk(id, 0, "abc").status, 200);
  {
    std::lock_guard lock(world.mutex);
    world.user = "somebody else";
  }
  expect_error(chunk(id, 3, "def"), error_e::no_user);
  expect_discarded(1);
  expect_error(post("upload/finish", {{"id", id}}), error_e::not_found);
}

TEST_F(FilesHttp, RequestsPerClientAreLimited) {
  world.files["C:\\a.txt"] = "x";
  auto id = start(6);
  world.read_delay_ms = 1000;
  std::vector<asio::ip::tcp::socket> slow;
  for (int i = 0; i < 8; ++i) {
    slow.push_back(connect());
    send(slow.back(), "POST", "/files/v1/read", READ.dump());
  }
  std::this_thread::sleep_for(100ms);

  auto begin = std::chrono::steady_clock::now();
  expect_error(post("stat", {{"path", "C:\\a.txt"}}), error_e::too_many);
  // These work all the same
  EXPECT_EQ(request("GET", "/files/v1/info").status, 200);
  EXPECT_EQ(post("upload/cancel", {{"id", id}}).status, 200);
  expect_discarded(1);
  // And so does another client, though the first has more waiting than there are workers
  be_client("another");
  EXPECT_EQ(post("stat", {{"path", "C:\\a.txt"}}).status, 200);
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 700ms);
  be_client("client-uuid");

  for (auto &socket : slow) {
    EXPECT_EQ(receive(socket).body, "x");
  }
  EXPECT_EQ(post("stat", {{"path", "C:\\a.txt"}}).status, 200);
}

TEST_F(FilesHttp, UnsentAnswersCount) {
  world.files["C:\\a.txt"] = std::string(files::MAX_CHUNK, 'x');
  auto ask = READ;
  ask["length"] = files::MAX_CHUNK;
  std::vector<asio::ip::tcp::socket> lazy;
  for (int i = 0; i < 8; ++i) {
    lazy.push_back(connect());
    lazy.back().set_option(asio::socket_base::receive_buffer_size(4096));
    send(lazy.back(), "POST", "/files/v1/read", ask.dump());
  }
  std::this_thread::sleep_for(1s);  // all are answered by now, but nobody takes the answers
  expect_error(post("stat", {{"path", "C:\\a.txt"}}), error_e::too_many);

  lazy.clear();  // gone without reading
  int status = 0;
  for (int i = 0; i < 100 && status != 200; ++i) {
    std::this_thread::sleep_for(20ms);
    status = post("stat", {{"path", "C:\\a.txt"}}).status;
  }
  EXPECT_EQ(status, 200);
}

TEST_F(FilesHttp, OneAfterAnotherIsNeverTooMany) {
  world.files["C:\\a.txt"] = "x";
  auto socket = connect();
  for (int i = 0; i < 200; ++i) {
    send(socket, "POST", "/files/v1/read", READ.dump());
    ASSERT_EQ(receive(socket).status, 200) << i;
  }
}

namespace {
  class FilesHttpQuick: public FilesHttp {
  protected:
    files::limits_t limits() override {
      files::limits_t limits;
      limits.housekeeping = 500ms;
      limits.download_logged = 300ms;
      limits.stop_grace = 100ms;
      limits.stop_limit = 600ms;
      return limits;
    }
  };
}  // namespace

TEST_F(FilesHttpQuick, RepeatedRefusalsAreCounted) {
  auto name = unique("refused");
  {
    std::lock_guard lock(world.mutex);
    world.client = name;
  }
  auto before = lines_with("upload refused (bad_path)");
  auto more = lines_with("upload refused (bad_path) 19 more times");
  auto ask = START;
  ask["dir"] = "C:\\" + name + "\\..";
  for (int i = 0; i < 20; ++i) {
    post("upload/start", ask);
  }
  EXPECT_EQ(lines_with("upload refused (bad_path)"), before + 1);
  std::this_thread::sleep_for(1200ms);
  EXPECT_EQ(lines_with("upload refused (bad_path)"), before + 2);
  EXPECT_EQ(lines_with("upload refused (bad_path) 19 more times"), more + 1);
}

TEST_F(FilesHttpQuick, StopDoesntWaitForAStuckDisk) {
  world.files["C:\\a.txt"] = "x";
  auto id = start(6);
  world.read_delay_ms = 2500;
  auto stuck = connect();
  send(stuck, "POST", "/files/v1/read", READ.dump());
  std::this_thread::sleep_for(100ms);
  auto begin = std::chrono::steady_clock::now();
  service->stop();
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 1500ms);
  EXPECT_EQ(world.discarded, 1);  // the healthy upload is still cleaned up
  std::this_thread::sleep_for(3s);  // the thread left behind uses this test's data
}

#ifdef _WIN32
/// A disk call that never ends by itself, but can be cancelled.
TEST_F(FilesHttpQuick, StopCancelsDiskCalls) {
  auto pipe = CreateNamedPipeW(L"\\\\.\\pipe\\opossum-files-test", PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, nullptr);
  ASSERT_NE(pipe, INVALID_HANDLE_VALUE);
  std::atomic<DWORD> code = 0;
  service->post("client", [&]() {
    ConnectNamedPipe(pipe, nullptr);
    code = GetLastError();
    return files::answer_t {};
  }, [](const files::answer_t &) {
  });
  std::this_thread::sleep_for(100ms);
  service->stop();
  EXPECT_EQ(code, (DWORD) ERROR_OPERATION_ABORTED);
  CloseHandle(pipe);
}
#endif

TEST_F(FilesHttpQuick, EveryDownloadFromTheStartIsLogged) {
  auto name = unique("again");
  auto path = "C:\\" + name;
  world.files[path] = "0123456789";
  json ask {{"path", path}, {"tag", "tag"}, {"offset", 0}, {"length", 5}};
  for (int i = 0; i < 5; ++i) {
    post("read", ask);
  }
  EXPECT_EQ(lines_with(name), 1);
  std::this_thread::sleep_for(400ms);
  ask["offset"] = 5;
  post("read", ask);  // goes on with the first one
  EXPECT_EQ(lines_with(name), 1);
  ask["offset"] = 0;
  for (int i = 0; i < 5; ++i) {
    post("read", ask);
  }
  EXPECT_EQ(lines_with(name), 2);
}

#ifdef _WIN32
/// Removing the files of open uploads must not be cancelled along with the stuck disk calls.
TEST_F(FilesHttpQuick, StopLetsUploadsBeRemoved) {
  constexpr auto PIPE = L"\\\\.\\pipe\\opossum-files-test-discard";
  auto pipe = CreateNamedPipeW(PIPE, PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, nullptr);
  ASSERT_NE(pipe, INVALID_HANDLE_VALUE);
  std::atomic<DWORD> code = 0;
  start(6);
  world.on_discard = [&]() {
    code = ConnectNamedPipe(pipe, nullptr) ? ERROR_SUCCESS : GetLastError();
  };
  std::thread slow_disk([&]() {
    std::this_thread::sleep_for(300ms);  // longer than stop_grace
    CloseHandle(CreateFileW(PIPE, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
  });
  service->stop();
  slow_disk.join();
  EXPECT_EQ(code, (DWORD) ERROR_SUCCESS);
  EXPECT_EQ(world.discarded, 1);
  CloseHandle(pipe);
}
#endif
