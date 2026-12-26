/**
 * @file tests/unit/test_files.cpp
 * @brief Tests for the platform-neutral part of file transfer.
 */
#include "../tests_common.h"

// standard includes
#include <thread>

// local includes
#include <src/files.h>

using namespace std::literals;
using files::action_e;
using files::error_e;
using crypto::PERM;

namespace {
  constexpr auto UP = (PERM) ((uint32_t) PERM::file_upload | (uint32_t) PERM::view);
  constexpr auto DOWN = (PERM) ((uint32_t) PERM::file_dwnload | (uint32_t) PERM::view);

  std::string repeat(std::string_view text, int n) {
    std::string out;
    while (n-- > 0) {
      out += text;
    }
    return out;
  }
}  // namespace

TEST(FilesRules, ValidPaths) {
  for (auto path : {"C:\\"s, "C:\\Users\\x\\perch\u00e9.txt"s, "d:\\a b\\\U0001F99D.txt"s, "C:\\.config\\a..b"s, "C:\\COM10"s, "C:\\console.txt"s}) {
    EXPECT_TRUE(files::valid_path(path)) << path;
  }
}

TEST(FilesRules, InvalidPaths) {
  for (auto path : {
         ""s,
         "C:"s,
         "C:a"s,
         "\\a"s,
         "a\\b"s,
         "\\\\srv\\x"s,
         "\\\\?\\C:\\x"s,
         "\\\\.\\C:"s,
         "\\??\\C:\\x"s,
         "1:\\a"s,
         "C:\\a\\..\\b"s,
         "C:\\.."s,
         "C:\\a\\.\\b"s,
         "C:\\a\\\\b"s,
         "C:\\a.txt:s"s,
         "C:\\a::$DATA"s,
         "C:\\NUL"s,
         "C:\\nul .txt"s,
         "C:\\com1.txt"s,
         "C:\\COM\u00b9"s,
         "C:\\conout$"s,
         "C:\\aux\\b"s,
         "C:\\a."s,
         "C:\\a "s,
         "C:\\a. \\b"s,
         "C:/a"s,
         "C:\\a/b"s,
         "C:\\a*"s,
         "C:\\a\x01"s,
         "C:\\a\0b"s,
         "C:\\a\xff"s,
         "C:\\\xc0\xae\xc0\xae"s,  // overlong ".."
         "C:\\\xed\xa0\x80"s,  // surrogate
         "C:\\\xe2\x82"s,  // cut short
       }) {
    EXPECT_FALSE(files::valid_path(path)) << path;
  }
}

TEST(FilesRules, Names) {
  for (auto name : {".gitignore"s, "a.txt"s, "perch\u00e9 \U0001F99D"s, repeat("a", 255), repeat("\u00e9", 255)}) {
    EXPECT_TRUE(files::valid_name(name)) << name;
  }
  for (auto name : {""s, "a\\b"s, "a/b"s, "."s, ".."s, "CON"s, "con.txt"s, "a:b"s, "a*"s, "a?"s, "a|b"s, "a\"b"s, "<a>"s, "a\n"s, "a."s, "a "s, "C:\\a"s, repeat("a", 256), repeat("\U0001F99D", 128)}) {
    EXPECT_FALSE(files::valid_name(name)) << name;
  }
}

TEST(FilesRules, NumberedNames) {
  EXPECT_EQ(files::numbered_name("a.txt", 0), "a.txt");
  EXPECT_EQ(files::numbered_name("a.txt", 1), "a (1).txt");
  EXPECT_EQ(files::numbered_name("a.tar.gz", 2), "a.tar (2).gz");
  EXPECT_EQ(files::numbered_name(".env", 1), ".env (1)");
  EXPECT_EQ(files::numbered_name("a", 1), "a (1)");

  for (auto name : {repeat("a", 251) + ".txt", repeat("\U0001F99D", 125) + ".txt", repeat("\u00e9", 255)}) {
    auto numbered = files::numbered_name(name, 12);
    EXPECT_TRUE(files::valid_name(numbered)) << numbered;
    EXPECT_NE(numbered.find(" (12)"), numbered.npos);
  }
}

TEST(FilesRules, KindsAndStatuses) {
  const std::vector<std::tuple<error_e, std::string_view, int>> table {
    {error_e::disabled, "disabled", 403},
    {error_e::no_permission, "no_permission", 403},
    {error_e::not_streaming, "not_streaming", 403},
    {error_e::no_user, "no_user", 409},
    {error_e::not_found, "not_found", 404},
    {error_e::access_denied, "access_denied", 403},
    {error_e::bad_path, "bad_path", 400},
    {error_e::bad_request, "bad_request", 400},
    {error_e::bad_offset, "bad_offset", 409},
    {error_e::changed, "changed", 409},
    {error_e::in_use, "in_use", 409},
    {error_e::disk_full, "disk_full", 507},
    {error_e::too_large, "too_large", 413},
    {error_e::too_many, "too_many", 429},
    {error_e::failed, "failed", 500},
  };
  for (auto [error, kind, status] : table) {
    EXPECT_EQ(files::kind(error), kind);
    EXPECT_EQ(files::status(error), status) << kind;
  }
}

TEST(FilesRules, CheckOrder) {
  for (auto action : {action_e::places, action_e::list, action_e::stat, action_e::read, action_e::upload}) {
    auto all = PERM::_all;
    EXPECT_EQ(files::check(action, false, PERM::_no, false), error_e::disabled);
    EXPECT_EQ(files::check(action, true, PERM::_no, false), error_e::no_permission);
    EXPECT_EQ(files::check(action, true, all, false), error_e::not_streaming);
    EXPECT_EQ(files::check(action, true, all, true), std::nullopt);
    EXPECT_EQ(files::check(action, true, PERM::_default, true), error_e::no_permission);
    // Both file permissions, but not view
    EXPECT_EQ(files::check(action, true, PERM::_all_opeiations, true), error_e::no_permission);
  }
}

TEST(FilesRules, CheckPermissionPerAction) {
  for (auto action : {action_e::places, action_e::list}) {
    EXPECT_EQ(files::check(action, true, UP, true), std::nullopt);
    EXPECT_EQ(files::check(action, true, DOWN, true), std::nullopt);
  }
  for (auto action : {action_e::stat, action_e::read}) {
    EXPECT_EQ(files::check(action, true, UP, true), error_e::no_permission);
    EXPECT_EQ(files::check(action, true, DOWN, true), std::nullopt);
  }
  EXPECT_EQ(files::check(action_e::upload, true, UP, true), std::nullopt);
  EXPECT_EQ(files::check(action_e::upload, true, DOWN, true), error_e::no_permission);
}

TEST(FilesRules, CancelAlwaysPasses) {
  for (bool enabled : {false, true}) {
    for (bool streaming : {false, true}) {
      EXPECT_EQ(files::check(action_e::cancel, enabled, PERM::_no, streaming), std::nullopt);
    }
  }
}

TEST(FilesRules, Tags) {
  EXPECT_EQ(files::make_tag(5, 7), files::make_tag(5, 7));
  EXPECT_NE(files::make_tag(5, 7), files::make_tag(6, 7));
  EXPECT_NE(files::make_tag(5, 7), files::make_tag(5, 8));
  EXPECT_NE(files::make_tag(5, 7), files::make_tag(7, 5));
  EXPECT_NE(files::make_tag(0x100000005, 7), files::make_tag(5, 7));
}

namespace {
  struct disk_t {
    std::string content;
    std::vector<std::uint64_t> offsets;
    int opened = 0;
    int finished = 0;
    std::vector<files::end_e> discarded;
    std::optional<error_e> write_error;
    std::optional<error_e> finish_error;
    bool keep = true;
  };

  class fake_sink_t: public files::sink_t {
  public:
    explicit fake_sink_t(disk_t &disk):
        disk(disk) {
    }

    std::optional<error_e> write(std::uint64_t offset, std::string_view bytes) override {
      if (disk.write_error) {
        return disk.write_error;
      }
      disk.offsets.push_back(offset);
      if (disk.keep) {
        disk.content += bytes;
      }
      return std::nullopt;
    }

    files::result_t<files::finished_t> finish() override {
      if (disk.finish_error) {
        return std::unexpected(*disk.finish_error);
      }
      ++disk.finished;
      return files::finished_t {"a.txt", "C:\\a.txt"};
    }

    void discard(files::end_e why) override {
      disk.discarded.push_back(why);
    }

    disk_t &disk;
  };

  class FilesUploads: public ::testing::Test {
  protected:
    files::upload_registry_t::factory_t factory() {
      return [this](const std::string &) -> files::result_t<files::sink_ptr_t> {
        ++disk.opened;
        return std::make_unique<fake_sink_t>(disk);
      };
    }

    static files::upload_request_t request(const std::string &key, std::uint64_t size) {
      return {key, "C:\\in", "a.txt", size, "me"};
    }

    std::string start(const std::string &client, const std::string &key, std::uint64_t size) {
      auto id = registry.start(client, request(key, size), factory());
      EXPECT_TRUE(id);
      return id.value_or("");
    }

    void expect_error(const std::expected<std::uint64_t, files::chunk_error_t> &result, error_e error) {
      ASSERT_FALSE(result);
      EXPECT_EQ(files::kind(result.error().error), files::kind(error));
    }

    disk_t disk;
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
    files::upload_registry_t registry {[this]() {
      return now;
    }};
  };
}  // namespace

TEST_F(FilesUploads, WholeUpload) {
  auto id = start("a", "k", 6);
  EXPECT_EQ(id.size(), 32);
  EXPECT_EQ(id.find_first_not_of("0123456789abcdef"), id.npos);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  EXPECT_EQ(registry.chunk("a", id, "me", 3, "def"), 6);
  auto done = registry.finish("a", id, "me");
  ASSERT_TRUE(done);
  EXPECT_EQ(done->name, "a.txt");
  EXPECT_EQ(done->path, "C:\\a.txt");
  EXPECT_EQ(disk.content, "abcdef");
  EXPECT_TRUE(disk.discarded.empty());
}

TEST_F(FilesUploads, SameKeySameId) {
  auto id = start("a", "k", 1);
  EXPECT_EQ(start("a", "k", 1), id);
  EXPECT_EQ(disk.opened, 1);
  EXPECT_NE(start("a", "k2", 1), id);
  EXPECT_NE(start("b", "k", 1), id);  // another client's key is another upload
  EXPECT_EQ(disk.opened, 3);
}

TEST_F(FilesUploads, SameKeyAtTheSameTime) {
  std::string first;
  auto slow = [this](const std::string &) -> files::result_t<files::sink_ptr_t> {
    std::this_thread::sleep_for(200ms);
    ++disk.opened;
    return std::make_unique<fake_sink_t>(disk);
  };
  std::thread other([&]() {
    first = registry.start("a", request("k", 1), slow).value_or("");
  });
  auto second = registry.start("a", request("k", 1), slow).value_or("?");
  other.join();
  EXPECT_EQ(first, second);
  EXPECT_EQ(disk.opened, 1);
}

TEST_F(FilesUploads, FailedStartCanBeRepeated) {
  auto fail = [](const std::string &) -> files::result_t<files::sink_ptr_t> {
    return std::unexpected(error_e::disk_full);
  };
  EXPECT_EQ(registry.start("a", request("k", 1), fail).error(), error_e::disk_full);
  auto explode = [](const std::string &) -> files::result_t<files::sink_ptr_t> {
    throw std::runtime_error("x");
  };
  EXPECT_EQ(registry.start("a", request("k", 1), explode).error(), error_e::failed);
  start("a", "k", 1);
  EXPECT_EQ(disk.opened, 1);
}

TEST_F(FilesUploads, Offsets) {
  auto id = start("a", "k", 10);
  auto ahead = registry.chunk("a", id, "me", 1, "x");
  expect_error(ahead, error_e::bad_offset);
  EXPECT_EQ(ahead.error().received, 0);

  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abcd"), 4);
  auto repeated = registry.chunk("a", id, "me", 0, "abcd");
  expect_error(repeated, error_e::bad_offset);
  EXPECT_EQ(repeated.error().received, 4);
  EXPECT_EQ(disk.content, "abcd");
}

TEST_F(FilesUploads, MoreThanSize) {
  auto id = start("a", "k", 3);
  expect_error(registry.chunk("a", id, "me", 0, "abcd"), error_e::bad_request);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  expect_error(registry.chunk("a", id, "me", 3, "d"), error_e::bad_request);
  EXPECT_EQ(disk.content, "abc");
}

TEST_F(FilesUploads, ChunkSizeLimit) {
  auto id = start("a", "k", 20'000'000);
  std::string bytes(files::MAX_CHUNK + 1, 'x');
  expect_error(registry.chunk("a", id, "me", 0, bytes), error_e::too_large);
  bytes.pop_back();
  EXPECT_EQ(registry.chunk("a", id, "me", 0, bytes), files::MAX_CHUNK);
}

TEST_F(FilesUploads, FinishEarlyAndTwice) {
  auto id = start("a", "k", 3);
  EXPECT_EQ(registry.finish("a", id, "me").error(), error_e::bad_request);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  auto once = registry.finish("a", id, "me");
  auto twice = registry.finish("a", id, "me");
  ASSERT_TRUE(once && twice);
  EXPECT_EQ(once->path, twice->path);
  EXPECT_EQ(disk.finished, 1);

  // A late retry of the start or the last chunk doesn't open or write anything
  EXPECT_EQ(start("a", "k", 3), id);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc").error().received, 3);
  registry.cancel("a", id);
  EXPECT_TRUE(disk.discarded.empty());
  EXPECT_TRUE(registry.finish("a", id, "me"));
  EXPECT_EQ(disk.opened, 1);
}

TEST_F(FilesUploads, FailedFinishCanBeRepeated) {
  auto id = start("a", "k", 0);
  disk.finish_error = error_e::in_use;
  EXPECT_EQ(registry.finish("a", id, "me").error(), error_e::in_use);
  disk.finish_error.reset();
  EXPECT_TRUE(registry.finish("a", id, "me"));
}

TEST_F(FilesUploads, OtherClientsIdIsUnknown) {
  auto id = start("a", "k", 3);
  expect_error(registry.chunk("b", id, "me", 0, "abc"), error_e::not_found);
  EXPECT_EQ(registry.finish("b", id, "me").error(), error_e::not_found);
  registry.cancel("b", id);
  EXPECT_TRUE(disk.discarded.empty());
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
}

TEST_F(FilesUploads, TooMany) {
  std::vector<std::string> ids;
  for (int i = 0; i < 16; ++i) {
    ids.push_back(start("a", std::to_string(i), 0));
  }
  EXPECT_EQ(registry.start("a", request("one more", 0), factory()).error(), error_e::too_many);
  EXPECT_EQ(start("a", "3", 0), ids[3]);  // repeating is still fine
  start("b", "k", 0);
  EXPECT_TRUE(registry.finish("a", ids[0], "me"));  // finished ones don't count
  start("a", "one more", 0);
}

TEST_F(FilesUploads, IdleUploadsExpire) {
  auto id = start("a", "k", 10);
  now += 9min;
  registry.expire();
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  now += 9min;
  registry.expire();
  EXPECT_TRUE(disk.discarded.empty());
  now += 1min;
  registry.expire();
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::expired});
  expect_error(registry.chunk("a", id, "me", 3, "abc"), error_e::not_found);
}

TEST_F(FilesUploads, FinishedAreRememberedForTenMinutes) {
  auto id = start("a", "k", 0);
  ASSERT_TRUE(registry.finish("a", id, "me"));
  now += 9min;
  registry.expire();
  EXPECT_TRUE(registry.finish("a", id, "me"));
  now += 1min;
  registry.expire();
  EXPECT_EQ(registry.finish("a", id, "me").error(), error_e::not_found);
  EXPECT_TRUE(disk.discarded.empty());
}

TEST_F(FilesUploads, EmptyFile) {
  auto id = start("a", "k", 0);
  EXPECT_TRUE(registry.finish("a", id, "me"));
  EXPECT_TRUE(disk.offsets.empty());
}

TEST_F(FilesUploads, FailedWriteDiscards) {
  auto id = start("a", "k", 6);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  disk.write_error = error_e::disk_full;
  expect_error(registry.chunk("a", id, "me", 3, "def"), error_e::disk_full);
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::failed});
  expect_error(registry.chunk("a", id, "me", 3, "def"), error_e::not_found);
  EXPECT_EQ(registry.finish("a", id, "me").error(), error_e::not_found);
}

TEST_F(FilesUploads, Cancel) {
  auto id = start("a", "k", 6);
  registry.cancel("a", "unknown");
  registry.cancel("a", id);
  registry.cancel("a", id);
  EXPECT_EQ(registry.finish("a", id, "me").error(), error_e::not_found);
  EXPECT_TRUE(registry.dispose_cancelled());
  EXPECT_TRUE(registry.dispose_cancelled());
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::cancelled});
  expect_error(registry.chunk("a", id, "me", 0, "abc"), error_e::not_found);
}

TEST_F(FilesUploads, DiscardAll) {
  start("a", "k", 6);
  start("b", "k", 6);
  ASSERT_TRUE(registry.finish("a", start("a", "done", 0), "me"));
  registry.discard_all();
  EXPECT_EQ(disk.discarded, (std::vector {files::end_e::stopped, files::end_e::stopped}));
}

TEST_F(FilesUploads, OffsetsAbove4GiB) {
  constexpr std::uint64_t size = 0x1'0000'0000 + 2 * files::MAX_CHUNK;
  disk.keep = false;
  auto id = start("a", "k", size);
  std::string bytes(files::MAX_CHUNK, 'x');
  std::uint64_t sent = 0;
  while (sent < size) {
    auto received = registry.chunk("a", id, "me", sent, bytes);
    ASSERT_TRUE(received);
    sent += bytes.size();
    ASSERT_EQ(*received, sent);
  }
  EXPECT_EQ(disk.offsets.back(), 0x1'0000'0000 + files::MAX_CHUNK);
  EXPECT_TRUE(registry.finish("a", id, "me"));
}

TEST_F(FilesUploads, SlowUploadDoesntBlockOthers) {
  class slow_sink_t: public fake_sink_t {
  public:
    using fake_sink_t::fake_sink_t;

    std::optional<error_e> write(std::uint64_t, std::string_view) override {
      std::this_thread::sleep_for(500ms);
      return std::nullopt;
    }
  };

  auto slow = registry.start("a", request("slow", 1), [this](const std::string &) -> files::result_t<files::sink_ptr_t> {
    return std::make_unique<slow_sink_t>(disk);
  });
  ASSERT_TRUE(slow);
  std::thread writer([&]() {
    EXPECT_EQ(registry.chunk("a", *slow, "me", 0, "x"), 1);
  });
  std::this_thread::sleep_for(50ms);

  auto begin = std::chrono::steady_clock::now();
  auto id = start("a", "k", 1);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "x"), 1);
  registry.expire();
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 300ms);
  writer.join();
}

TEST(FilesRules, TempNames) {
  auto hex = repeat("0a", 16);
  EXPECT_TRUE(files::temp_name("~opossum-" + hex + ".part"));
  for (auto name : {"~opossum-.part"s, "~opossum-notes.part"s, "~opossum-" + hex + "0.part", "~opossum-" + hex + ".part (1)", "~opossum-" + repeat("0G", 16) + ".part", hex}) {
    EXPECT_FALSE(files::temp_name(name)) << name;
  }
}

TEST_F(FilesUploads, SameKeyForAnotherFile) {
  auto id = start("a", "k", 3);
  auto other_dir = request("k", 3);
  other_dir.dir = "C:\\other";
  auto other_name = request("k", 3);
  other_name.name = "b.txt";
  for (auto &other : {other_dir, other_name, request("k", 4)}) {
    EXPECT_EQ(registry.start("a", other, factory()).error(), error_e::bad_request);
  }
  EXPECT_EQ(disk.opened, 1);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
}

TEST_F(FilesUploads, AnotherUserSignedIn) {
  auto id = start("a", "k", 3);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "ab"), 2);
  expect_error(registry.chunk("a", id, "other", 2, "c"), error_e::no_user);
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::user_changed});
  expect_error(registry.chunk("a", id, "me", 2, "c"), error_e::not_found);

  id = start("a", "k", 0);
  EXPECT_EQ(registry.finish("a", id, "other").error(), error_e::no_user);
  EXPECT_EQ(disk.discarded.size(), 2);
  EXPECT_EQ(disk.finished, 0);

  // A repeated key doesn't find the other user's upload
  id = start("a", "k", 3);
  auto theirs = request("k", 3);
  theirs.owner = "other";
  EXPECT_NE(registry.start("a", theirs, factory()).value(), id);
  EXPECT_EQ(disk.discarded.size(), 3);
}

TEST_F(FilesUploads, OnlyBytesKeepAnUploadAlive) {
  auto id = start("a", "k", 3);
  EXPECT_EQ(registry.chunk("a", id, "me", 0, "abc"), 3);
  disk.finish_error = error_e::in_use;
  now += 9min;
  EXPECT_EQ(start("a", "k", 3), id);
  EXPECT_EQ(registry.chunk("a", id, "me", 3, ""), 3);
  EXPECT_FALSE(registry.finish("a", id, "me"));
  now += 1min;
  registry.expire();
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::expired});
}

TEST_F(FilesUploads, CancelNeverWaits) {
  class stuck_sink_t: public fake_sink_t {
  public:
    using fake_sink_t::fake_sink_t;

    std::optional<error_e> write(std::uint64_t, std::string_view) override {
      std::this_thread::sleep_for(500ms);
      return std::nullopt;
    }
  };

  auto id = registry.start("a", request("k", 2), [this](const std::string &) -> files::result_t<files::sink_ptr_t> {
    return std::make_unique<stuck_sink_t>(disk);
  });
  ASSERT_TRUE(id);
  std::thread writer([&]() {
    EXPECT_TRUE(registry.chunk("a", *id, "me", 0, "x"));
  });
  std::this_thread::sleep_for(50ms);
  auto begin = std::chrono::steady_clock::now();
  registry.cancel("a", *id);
  EXPECT_FALSE(registry.dispose_cancelled());
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 200ms);
  expect_error(registry.chunk("a", *id, "me", 1, "x"), error_e::not_found);
  writer.join();
  EXPECT_TRUE(registry.dispose_cancelled());
  EXPECT_EQ(disk.discarded, std::vector {files::end_e::cancelled});
}

TEST_F(FilesUploads, CancelledOnesCountUntilTheirFileIsGone) {
  for (std::size_t i = 0; i < files::MAX_UPLOADS; ++i) {
    registry.cancel("a", start("a", std::to_string(i), 1));
  }
  EXPECT_EQ(registry.start("a", request("more", 1), factory()).error(), error_e::too_many);
  EXPECT_TRUE(registry.dispose_cancelled());
  EXPECT_NE(start("a", "more", 1), "");
}
