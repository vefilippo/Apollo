/**
 * @file tests/unit/platform/test_files_windows.cpp
 * @brief Tests for file access as the signed-in user.
 */
#include "../../tests_common.h"
#include "../../tests_log_checker.h"

#ifdef _WIN32

  // standard includes
  #include <filesystem>
  #include <fstream>
  #include <numeric>
  #include <thread>

  // platform includes
  #include <Windows.h>
  #include <sddl.h>
  #include <winioctl.h>

  // local includes
  #include <src/config.h>
  #include <src/platform/windows/files.h>
  #include <src/platform/windows/misc.h>
  #include <src/utility.h>

using namespace std::literals;
using files::error_e;
namespace fs = std::filesystem;
namespace wf = platf::files;

namespace {
  const std::string FANCY = "perch\u00e9 \U0001F99D.txt";

  HANDLE process_token() {
    HANDLE token = nullptr;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token);
    return token;
  }

  bool impersonating() {
    HANDLE token;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
      CloseHandle(token);
      return true;
    }
    return false;
  }

  bool deny_only_administrators(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (!GetTokenInformation(token, TokenGroups, buffer.data(), size, &size)) {
      return false;
    }
    auto groups = (TOKEN_GROUPS *) buffer.data();
    for (DWORD i = 0; i < groups->GroupCount; ++i) {
      if (IsWellKnownSid(groups->Groups[i].Sid, WinBuiltinAdministratorsSid)) {
        return (groups->Groups[i].Attributes & SE_GROUP_USE_FOR_DENY_ONLY) && !(groups->Groups[i].Attributes & SE_GROUP_ENABLED);
      }
    }
    return false;
  }

  /// Point an empty folder at any target, also ones that mklink refuses.
  bool make_junction(const fs::path &link, const std::wstring &target) {
    fs::create_directory(link);
    auto handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      return false;
    }

    // REPARSE_DATA_BUFFER for a mount point: tag, length, reserved, four name positions, names
    std::vector<std::uint8_t> data;
    auto put16 = [&](std::size_t value) {
      data.push_back(value & 0xFF);
      data.push_back(value >> 8);
    };
    auto bytes = target.size() * 2;
    put16(IO_REPARSE_TAG_MOUNT_POINT & 0xFFFF);
    put16(IO_REPARSE_TAG_MOUNT_POINT >> 16);
    put16(8 + bytes + 2 + 2);
    put16(0);
    put16(0);
    put16(bytes);
    put16(bytes + 2);
    put16(0);
    for (auto c : target) {
      put16(c);
    }
    put16(0);
    put16(0);

    DWORD size;
    auto done = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, data.data(), data.size(), nullptr, 0, &size, nullptr);
    CloseHandle(handle);
    return done;
  }

  class FilesWindows: public ::testing::Test {
  protected:
    void SetUp() override {
      static int count = 0;
      root = fs::temp_directory_path() / std::format("opossum-files-test-{}-{}", GetCurrentProcessId(), ++count);
      fs::create_directories(root);
      root = fs::canonical(root);

      auto raw = process_token();
      token = wf::normal_user_token(raw);
      CloseHandle(raw);
      ASSERT_TRUE(token);
    }

    void TearDown() override {
      EXPECT_FALSE(impersonating());
      wf::protect({}, {});
      wf::final_path_query = GetFinalPathNameByHandleW;
      // remove_all() follows junctions and would delete what they point to, so the links go first,
      // as links. If one can't be removed, leave everything where it is.
      for (auto link = links.rbegin(); link != links.rend(); ++link) {
        if (!RemoveDirectoryW(link->c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
          FAIL() << "couldn't remove a test link, please delete it by hand: " << *link;
        }
      }
      std::error_code ec;
      fs::remove_all(root, ec);
    }

    std::string path(const std::string &name = "") {
      auto base = platf::to_utf8(root.wstring());
      return name.empty() ? base : base + '\\' + name;
    }

    fs::path wide(const std::string &name) {
      return root / platf::from_utf8(name);
    }

    void write(const std::string &name, std::string_view content) {
      std::ofstream(wide(name), std::ios::binary) << content;
    }

    std::string content(const std::string &name) {
      std::ifstream in(wide(name), std::ios::binary);
      return {std::istreambuf_iterator<char>(in), {}};
    }

    bool link(const std::string &name, const std::wstring &target) {
      links.push_back(wide(name));
      return make_junction(wide(name), target);
    }

    /// A folder of this test seen through the loopback share. Never point a link at anything
    /// outside the test's own folder: a mistake in the cleanup would delete it.
    std::wstring through_network(const std::string &name) {
      auto real = wide(name).wstring();
      return L"localhost\\"s + real[0] + L"$" + real.substr(2);
    }

    std::vector<std::string> names() {
      std::vector<std::string> names;
      for (auto &entry : fs::directory_iterator(root)) {
        names.push_back(platf::to_utf8(entry.path().filename().wstring()));
      }
      std::ranges::sort(names);
      return names;
    }

    files::result_t<files::sink_ptr_t> upload(const std::string &name, std::uint64_t size, char id = 'a') {
      return wf::open_upload(token, path(), name, size, std::string(32, id));
    }

    fs::path root;
    std::vector<fs::path> links;
    wf::user_token_t token;
  };

  template<class T>
  void expect_error(const files::result_t<T> &result, error_e error) {
    ASSERT_FALSE(result);
    EXPECT_EQ(files::kind(result.error()), files::kind(error));
  }
}  // namespace

TEST_F(FilesWindows, List) {
  fs::create_directory(wide("zeta"));
  fs::create_directory(wide("Alpha"));
  write("b.txt", "12345");
  write("C.txt", "");
  write("a.txt", "1");
  write(FANCY, "x");
  SetFileAttributesW(wide("a.txt").c_str(), FILE_ATTRIBUTE_HIDDEN);
  SetFileAttributesW(wide("C.txt").c_str(), FILE_ATTRIBUTE_SYSTEM);

  auto listing = wf::list(token, path(), 0, 500);
  ASSERT_TRUE(listing);
  std::vector<std::string> names;
  for (auto &entry : listing->entries) {
    names.push_back(entry.name);
  }
  EXPECT_EQ(names, (std::vector<std::string> {"Alpha", "zeta", "a.txt", "b.txt", "C.txt", FANCY}));
  EXPECT_EQ(listing->total, 6);
  EXPECT_EQ(listing->parent, platf::to_utf8(root.parent_path().wstring()));
  EXPECT_TRUE(listing->entries[0].dir);
  EXPECT_FALSE(listing->entries[0].hidden);
  EXPECT_FALSE(listing->entries[2].dir);
  EXPECT_TRUE(listing->entries[2].hidden);
  EXPECT_EQ(listing->entries[3].size, 5);
  EXPECT_FALSE(listing->entries[3].hidden);
  EXPECT_TRUE(listing->entries[4].hidden);
  EXPECT_NEAR(listing->entries[3].modified, std::time(nullptr), 60);

  auto page = wf::list(token, path(), 1, 2);
  ASSERT_TRUE(page);
  EXPECT_EQ(page->total, 6);
  ASSERT_EQ(page->entries.size(), 2);
  EXPECT_EQ(page->entries[0].name, "zeta");
  EXPECT_EQ(page->entries[1].name, "a.txt");

  auto after = wf::list(token, path(), 100, 500);
  ASSERT_TRUE(after);
  EXPECT_EQ(after->total, 6);
  EXPECT_TRUE(after->entries.empty());
}

TEST_F(FilesWindows, ListManyEntries) {
  for (int i = 0; i < 1500; ++i) {
    write(std::format("file with a rather long name {:05}.txt", i), "");
  }
  auto listing = wf::list(token, path(), 1000, 500);
  ASSERT_TRUE(listing);
  EXPECT_EQ(listing->total, 1500);
  ASSERT_EQ(listing->entries.size(), 500);
  EXPECT_EQ(listing->entries.front().name, "file with a rather long name 01000.txt");
}

TEST_F(FilesWindows, ListRootsAndErrors) {
  auto drive = wf::list(token, "C:\\", 0, 500);
  ASSERT_TRUE(drive);
  EXPECT_FALSE(drive->parent);
  EXPECT_GT(drive->total, 0);

  auto folder = wf::list(token, "C:\\Windows", 0, 1);
  ASSERT_TRUE(folder);
  EXPECT_EQ(folder->parent, "C:\\");

  write("a.txt", "x");
  expect_error(wf::list(token, path("a.txt"), 0, 1), error_e::not_found);
  expect_error(wf::list(token, path("missing"), 0, 1), error_e::not_found);
  expect_error(wf::list(token, path("a*"), 0, 1), error_e::bad_path);
  expect_error(wf::list(token, "\\\\localhost\\C$", 0, 1), error_e::bad_path);

  fs::create_directory(wide("empty"));
  auto empty = wf::list(token, path("empty"), 0, 500);
  ASSERT_TRUE(empty);
  EXPECT_EQ(empty->total, 0);
}

TEST_F(FilesWindows, StatAndRead) {
  std::string bytes(300'000, '\0');
  std::iota(bytes.begin(), bytes.end(), 0);
  write(FANCY, bytes);

  auto stat = wf::stat(token, path(FANCY));
  ASSERT_TRUE(stat);
  EXPECT_EQ(stat->name, FANCY);
  EXPECT_EQ(stat->size, bytes.size());

  auto all = wf::read(token, path(FANCY), stat->tag, 0, files::MAX_CHUNK);
  ASSERT_TRUE(all);
  EXPECT_TRUE(all->bytes == bytes);
  EXPECT_EQ(all->file_size, bytes.size());

  auto part = wf::read(token, path(FANCY), stat->tag, 1000, 50);
  ASSERT_TRUE(part);
  EXPECT_TRUE(part->bytes == bytes.substr(1000, 50));

  auto end = wf::read(token, path(FANCY), stat->tag, bytes.size() - 10, 50);
  ASSERT_TRUE(end);
  EXPECT_TRUE(end->bytes == bytes.substr(bytes.size() - 10));

  auto past = wf::read(token, path(FANCY), stat->tag, bytes.size() + 10, 50);
  ASSERT_TRUE(past);
  EXPECT_TRUE(past->bytes.empty());
}

TEST_F(FilesWindows, EmptyFile) {
  write("empty", "");
  auto stat = wf::stat(token, path("empty"));
  ASSERT_TRUE(stat);
  EXPECT_EQ(stat->size, 0);
  auto piece = wf::read(token, path("empty"), stat->tag, 0, 100);
  ASSERT_TRUE(piece);
  EXPECT_TRUE(piece->bytes.empty());
}

TEST_F(FilesWindows, ReadErrors) {
  write("a.txt", "one");
  auto stat = wf::stat(token, path("a.txt"));
  ASSERT_TRUE(stat);
  write("a.txt", "three");
  expect_error(wf::read(token, path("a.txt"), stat->tag, 0, 10), error_e::changed);

  expect_error(wf::stat(token, path()), error_e::not_found);
  expect_error(wf::read(token, path(), stat->tag, 0, 10), error_e::not_found);
  expect_error(wf::stat(token, path("missing.txt")), error_e::not_found);
  expect_error(wf::stat(token, path("NUL")), error_e::bad_path);

  stat = wf::stat(token, path("a.txt"));
  ASSERT_TRUE(stat);
  auto locked = CreateFileW(wide("a.txt").c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  ASSERT_NE(locked, INVALID_HANDLE_VALUE);
  expect_error(wf::stat(token, path("a.txt")), error_e::in_use);
  expect_error(wf::read(token, path("a.txt"), stat->tag, 0, 10), error_e::in_use);
  CloseHandle(locked);
}

TEST_F(FilesWindows, SharesWithOtherPrograms) {
  write("a.txt", "abc");
  auto writer = CreateFileW(wide("a.txt").c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
  ASSERT_NE(writer, INVALID_HANDLE_VALUE);
  EXPECT_TRUE(wf::stat(token, path("a.txt")));
  CloseHandle(writer);
}

TEST_F(FilesWindows, AccessDenied) {
  write("a.txt", "secret");
  PSECURITY_DESCRIPTOR nobody;
  ASSERT_TRUE(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &nobody, nullptr));
  ASSERT_TRUE(SetFileSecurityW(wide("a.txt").c_str(), DACL_SECURITY_INFORMATION, nobody));
  LocalFree(nobody);
  expect_error(wf::stat(token, path("a.txt")), error_e::access_denied);
  PSECURITY_DESCRIPTOR everybody;
  ASSERT_TRUE(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &everybody, nullptr));
  EXPECT_TRUE(SetFileSecurityW(wide("a.txt").c_str(), DACL_SECURITY_INFORMATION, everybody));  // so it can be cleaned up
  LocalFree(everybody);
  expect_error(wf::open_upload(token, "C:\\Windows\\System32", "opossum-test.txt", 1, std::string(32, 'a')), error_e::access_denied);
}

TEST_F(FilesWindows, SparseFileAbove4GiB) {
  constexpr std::uint64_t beyond = 0x1'0000'0000 + 123;
  auto file = CreateFileW(wide("big.bin").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
  ASSERT_NE(file, INVALID_HANDLE_VALUE);
  DWORD size;
  if (!DeviceIoControl(file, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &size, nullptr)) {
    CloseHandle(file);
    GTEST_SKIP() << "no sparse files here";
  }
  OVERLAPPED at {};
  at.Offset = (DWORD) beyond;
  at.OffsetHigh = beyond >> 32;
  ASSERT_TRUE(WriteFile(file, "needle", 6, &size, &at));
  CloseHandle(file);

  auto stat = wf::stat(token, path("big.bin"));
  ASSERT_TRUE(stat);
  EXPECT_EQ(stat->size, beyond + 6);
  auto piece = wf::read(token, path("big.bin"), stat->tag, beyond - 1, 100);
  ASSERT_TRUE(piece);
  EXPECT_EQ(piece->bytes, "\0needle"s);
}

TEST_F(FilesWindows, Upload) {
  auto sink = upload(FANCY, 6);
  ASSERT_TRUE(sink);
  auto temp = "~opossum-" + std::string(32, 'a') + ".part";
  EXPECT_EQ(names(), std::vector {temp});
  EXPECT_TRUE(GetFileAttributesW(wide(temp).c_str()) & FILE_ATTRIBUTE_HIDDEN);

  EXPECT_FALSE((*sink)->write(0, "abc"));
  EXPECT_FALSE((*sink)->write(3, "def"));
  auto done = (*sink)->finish();
  ASSERT_TRUE(done);
  EXPECT_EQ(done->name, FANCY);
  EXPECT_EQ(done->path, path(FANCY));
  sink->reset();

  EXPECT_EQ(names(), std::vector {FANCY});
  EXPECT_EQ(content(FANCY), "abcdef");
  EXPECT_FALSE(GetFileAttributesW(wide(FANCY).c_str()) & FILE_ATTRIBUTE_HIDDEN);
  EXPECT_NE(content(FANCY + ":Zone.Identifier").find("ZoneId=3"), std::string::npos);
}

TEST_F(FilesWindows, UploadNeverReplaces) {
  write("a.txt", "mine");
  fs::create_directory(wide("a (1).txt"));
  auto sink = upload("a.txt", 3);
  ASSERT_TRUE(sink);
  EXPECT_FALSE((*sink)->write(0, "new"));
  auto done = (*sink)->finish();
  ASSERT_TRUE(done);
  EXPECT_EQ(done->name, "a (2).txt");
  EXPECT_EQ(done->path, path("a (2).txt"));
  sink->reset();
  EXPECT_EQ(content("a.txt"), "mine");
  EXPECT_EQ(content("a (2).txt"), "new");
}

TEST_F(FilesWindows, UploadDiscarded) {
  auto sink = upload("a.txt", 3);
  ASSERT_TRUE(sink);
  EXPECT_FALSE((*sink)->write(0, "ab"));
  (*sink)->discard(files::end_e::cancelled);
  EXPECT_TRUE(names().empty());

  // Also when it is simply dropped
  auto dropped = upload("a.txt", 3);
  ASSERT_TRUE(dropped);
  dropped->reset();
  EXPECT_TRUE(names().empty());
}

TEST_F(FilesWindows, UploadLongPath) {
  // The temporary file's path is over the classic limit of 260, the final one isn't,
  // so the ordinary cleanup can still remove it
  auto name = std::string(235 - path().size() - 1, 'd');
  auto dir = path(name);
  ASSERT_TRUE(fs::create_directory(wide(name)));
  auto sink = wf::open_upload(token, dir, "a.txt", 3, std::string(32, 'a'));
  ASSERT_TRUE(sink);
  EXPECT_FALSE((*sink)->write(0, "abc"));
  auto done = (*sink)->finish();
  ASSERT_TRUE(done);
  sink->reset();
  auto stat = wf::stat(token, done->path);
  ASSERT_TRUE(stat);
  EXPECT_EQ(stat->size, 3);
}

TEST_F(FilesWindows, UploadErrors) {
  expect_error(wf::open_upload(token, path("missing"), "a.txt", 1, std::string(32, 'a')), error_e::not_found);
  expect_error(upload("a.txt", 0x7FFF'FFFF'FFFF'FFFF), error_e::disk_full);
  expect_error(upload("..\\a.txt", 1), error_e::bad_path);
  expect_error(upload("a.txt:s", 1), error_e::bad_path);
  expect_error(upload("~opossum-" + std::string(32, 'a') + ".part", 1), error_e::bad_path);
  write("file", "x");
  expect_error(wf::open_upload(token, path("file"), "a.txt", 1, std::string(32, 'a')), error_e::not_found);
  EXPECT_EQ(names(), std::vector {"file"s});
}

TEST_F(FilesWindows, StaleLeftoversRemoved) {
  auto make = [&](const std::string &name, int hours, bool hidden) {
    write(name, "x");
    fs::last_write_time(wide(name), fs::file_time_type::clock::now() - std::chrono::hours(hours));
    if (hidden) {
      SetFileAttributesW(wide(name).c_str(), FILE_ATTRIBUTE_HIDDEN);
    }
  };
  auto old = "~opossum-" + std::string(32, 'b') + ".part";
  auto fresh = "~opossum-" + std::string(32, 'c') + ".part";
  auto visible = "~opossum-" + std::string(32, 'd') + ".part";
  auto other = "~opossum-notes.part"s;
  make(old, 25, true);
  make(fresh, 23, true);
  make(visible, 25, false);  // as left by a crash just before the renaming
  make(other, 25, true);

  auto sink = upload("a.txt", 0);
  ASSERT_TRUE(sink);
  sink->reset();
  EXPECT_EQ(names(), (std::vector {fresh, other}));
}

TEST_F(FilesWindows, JunctionToNetworkRefused) {
  fs::create_directory(wide("real"));
  write("real\\a.txt", "abc");
  if (!link("net", L"\\??\\UNC\\" + through_network("real"))) {
    GTEST_SKIP() << "couldn't make a junction to a network share: " << GetLastError();
  }
  expect_error(wf::list(token, path("net"), 0, 10), error_e::bad_path);
  expect_error(wf::stat(token, path("net\\a.txt")), error_e::bad_path);
  expect_error(wf::open_upload(token, path("net"), "b.txt", 1, std::string(32, 'a')), error_e::bad_path);
}

TEST_F(FilesWindows, SymlinkToNetworkRefused) {
  fs::create_directory(wide("real"));
  links.push_back(wide("link"));
  auto created = CreateSymbolicLinkW(wide("link").c_str(), (L"\\\\" + through_network("real")).c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
  if (!created) {
    GTEST_SKIP() << "couldn't make a symbolic link: " << GetLastError();
  }
  expect_error(wf::list(token, path("link"), 0, 10), error_e::bad_path);
  expect_error(wf::open_upload(token, path("link"), "a.txt", 1, std::string(32, 'a')), error_e::bad_path);
}

/// The first link looks local, so only the check of what was really opened can refuse it.
TEST_F(FilesWindows, LinkBehindLinkToNetworkRefused) {
  fs::create_directory(wide("real"));
  write("real\\a.txt", "abc");
  if (!link("inner", L"\\??\\UNC\\" + through_network("real")) || !link("outer", L"\\??\\" + wide("inner").wstring())) {
    GTEST_SKIP() << "couldn't make the junctions: " << GetLastError();
  }
  expect_error(wf::list(token, path("outer"), 0, 10), error_e::bad_path);
  expect_error(wf::stat(token, path("outer\\a.txt")), error_e::bad_path);
  expect_error(wf::open_upload(token, path("outer"), "b.txt", 1, std::string(32, 'a')), error_e::bad_path);
  EXPECT_EQ(std::distance(fs::directory_iterator(wide("real")), fs::directory_iterator()), 1);
}

TEST_F(FilesWindows, OpenedNetworkFileRefused) {
  write("a.txt", "abc");
  auto open = [](const std::wstring &path) {
    return CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  };
  auto local = open(wide("a.txt").wstring());
  ASSERT_NE(local, INVALID_HANDLE_VALUE);
  EXPECT_EQ(wf::check_opened(local), std::nullopt);
  CloseHandle(local);

  auto device = open(L"\\\\.\\NUL");
  ASSERT_NE(device, INVALID_HANDLE_VALUE);
  EXPECT_EQ(wf::check_opened(device), error_e::bad_path);
  CloseHandle(device);

  auto remote = open(L"\\\\" + through_network("a.txt"));
  if (remote == INVALID_HANDLE_VALUE) {
    GTEST_SKIP() << "the loopback share can't be reached: " << GetLastError();
  }
  EXPECT_EQ(wf::check_opened(remote), error_e::bad_path);
  CloseHandle(remote);
}

TEST_F(FilesWindows, JunctionToDeviceRefused) {
  if (!link("device", L"\\??\\PIPE\\")) {
    GTEST_SKIP() << "couldn't make a junction to a device: " << GetLastError();
  }
  expect_error(wf::list(token, path("device"), 0, 10), error_e::bad_path);
}

TEST_F(FilesWindows, LocalJunctionWorks) {
  fs::create_directory(wide("real"));
  write("real\\a.txt", "abc");
  if (!link("link", L"\\??\\" + wide("real").wstring())) {
    GTEST_SKIP() << "couldn't make a junction: " << GetLastError();
  }
  auto listing = wf::list(token, path("link"), 0, 10);
  ASSERT_TRUE(listing);
  EXPECT_EQ(listing->total, 1);

  auto sink = wf::open_upload(token, path("link"), "b.txt", 0, std::string(32, 'a'));
  ASSERT_TRUE(sink);
  auto done = (*sink)->finish();
  ASSERT_TRUE(done);
  EXPECT_EQ(done->path, path("link\\b.txt"));
  EXPECT_TRUE(fs::exists(wide("real\\b.txt")));
}

TEST_F(FilesWindows, SameNameAtTheSameTime) {
  for (int round = 0; round < 50; ++round) {
    auto name = std::format("{}.txt", round);
    auto a = upload(name, 1, 'a');
    auto b = upload(name, 1, 'b');
    ASSERT_TRUE(a && b);
    EXPECT_FALSE((*a)->write(0, "a"));
    EXPECT_FALSE((*b)->write(0, "b"));

    files::result_t<files::finished_t> done_a = std::unexpected(error_e::failed);
    auto done_b = done_a;
    std::atomic<int> ready = 0;
    auto together = [&ready]() {
      ++ready;
      while (ready < 2) {
      }
    };
    std::thread other([&]() {
      together();
      done_a = (*a)->finish();
    });
    together();
    done_b = (*b)->finish();
    other.join();

    ASSERT_TRUE(done_a && done_b);
    EXPECT_NE(done_a->name, done_b->name);
    a->reset();
    b->reset();
    EXPECT_EQ(content(done_a->name), "a");
    EXPECT_EQ(content(done_b->name), "b");
    EXPECT_TRUE(fs::exists(wide(name)));
    EXPECT_TRUE(fs::exists(wide(std::format("{} (1).txt", round))));
  }
}

TEST_F(FilesWindows, Places) {
  auto places = wf::places(token);
  ASSERT_TRUE(places);
  bool system_drive = false;
  for (auto &place : *places) {
    EXPECT_TRUE(files::valid_path(place.path)) << place.path;
    EXPECT_FALSE(place.label.empty());
    EXPECT_TRUE(wf::list(token, place.path, 0, 1)) << place.path;
    system_drive |= place.kind == "drive" && place.path == "C:\\";
  }
  EXPECT_TRUE(system_drive);
}

TEST(FilesWindowsToken, WhichTokensMustBeReduced) {
  constexpr DWORD medium = SECURITY_MANDATORY_MEDIUM_RID;
  constexpr DWORD high = SECURITY_MANDATORY_HIGH_RID;
  // An ordinary user, and an administrator's limited token
  EXPECT_FALSE(wf::must_reduce({false, TokenElevationTypeDefault, false, medium, false}));
  EXPECT_FALSE(wf::must_reduce({false, TokenElevationTypeLimited, false, medium, false}));
  // UAC off or the built-in Administrator, and "run as administrator"
  EXPECT_TRUE(wf::must_reduce({true, TokenElevationTypeDefault, true, high, false}));
  EXPECT_TRUE(wf::must_reduce({true, TokenElevationTypeFull, true, high, false}));
  // Any single sign of extra rights is enough
  EXPECT_TRUE(wf::must_reduce({true, TokenElevationTypeDefault, false, medium, false}));
  EXPECT_TRUE(wf::must_reduce({false, TokenElevationTypeFull, false, medium, false}));
  EXPECT_TRUE(wf::must_reduce({false, TokenElevationTypeDefault, true, medium, false}));
  EXPECT_TRUE(wf::must_reduce({false, TokenElevationTypeDefault, false, high, false}));
}

/// As above, but a chain of any length is refused before Windows is asked to follow it.
TEST_F(FilesWindows, LinkChains) {
  fs::create_directory(wide("real"));
  write("real\\a.txt", "abc");
  fs::create_directory(wide("folder"));
  ASSERT_TRUE(link("folder\\c", L"\\??\\" + wide("real").wstring()));
  ASSERT_TRUE(link("b", L"\\??\\" + wide("folder\\c").wstring()));
  ASSERT_TRUE(link("a", L"\\??\\" + wide("b").wstring() + L"\\"));
  auto stat = wf::stat(token, path("a\\a.txt"));
  ASSERT_TRUE(stat);
  EXPECT_EQ(stat->size, 3);

  // Through a folder behind the link, to a server that doesn't exist: asking it would take seconds
  ASSERT_TRUE(link("real\\net", L"\\??\\UNC\\opossum-no-such-server.invalid\\share"));
  auto begin = std::chrono::steady_clock::now();
  expect_error(wf::stat(token, path("a\\net\\a.txt")), error_e::bad_path);
  EXPECT_EQ(wf::check_before_open(path("a\\net\\a.txt")), error_e::bad_path);
  EXPECT_EQ(wf::check_before_open(path("a\\a.txt")), std::nullopt);
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 1s);

  ASSERT_TRUE(link("round1", L"\\??\\" + wide("round2").wstring()));
  ASSERT_TRUE(link("round2", L"\\??\\" + wide("round1").wstring()));
  expect_error(wf::list(token, path("round1"), 0, 1), error_e::bad_path);
}

TEST_F(FilesWindows, SubstitutedDrives) {
  wchar_t letter = 0;
  for (wchar_t c = L'Z'; c > L'D' && !letter; --c) {
    if (!(GetLogicalDrives() & (1 << (c - L'A')))) {
      letter = c;
    }
  }
  ASSERT_TRUE(letter);
  const wchar_t drive[] {letter, L':', 0};
  auto as_path = std::string {(char) letter} + ":\\a.txt";
  auto substitute = [&](const std::wstring &target, auto check) {
    ASSERT_TRUE(DefineDosDeviceW(DDD_RAW_TARGET_PATH, drive, target.c_str()));
    check();
    EXPECT_TRUE(DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, drive, target.c_str()));
  };

  write("a.txt", "abc");
  substitute(L"\\??\\" + root.wstring(), [&]() {
    EXPECT_TRUE(wf::stat(token, as_path));
  });
  substitute(L"\\??\\UNC\\" + through_network("real"), [&]() {
    expect_error(wf::stat(token, as_path), error_e::bad_path);
  });
  expect_error(wf::stat(token, as_path), error_e::not_found);
}

TEST_F(FilesWindows, UnreadableNamesAreLeftOut) {
  write("a.txt", "");
  write("b.txt", "");
  std::wstring broken = L"aa";
  broken += (wchar_t) 0xD83E;  // half of an emoji
  auto handle = CreateFileW((root / broken).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
  ASSERT_NE(handle, INVALID_HANDLE_VALUE);
  auto listing = wf::list(token, path(), 1, 10);
  CloseHandle(handle);
  ASSERT_TRUE(listing);
  EXPECT_EQ(listing->total, 2);
  ASSERT_EQ(listing->entries.size(), 1);
  EXPECT_EQ(listing->entries[0].name, "b.txt");
}

TEST_F(FilesWindows, UserId) {
  EXPECT_TRUE(wf::user_id(token).starts_with("S-1-5-21-"));
  EXPECT_EQ(wf::user_id({}), "");
}

TEST_F(FilesWindows, OwnConfigurationIsRefused) {
  fs::create_directories(wide("Long Config Folder\\inner"));
  write("Long Config Folder\\inner\\x.txt", "secret");
  fs::create_directory(wide("Long Config Folder 2"));  // same beginning, not protected
  write("Long Config Folder 2\\x.txt", "fine");
  write("state file.json", "secret");
  write("other.json", "fine");
  ASSERT_TRUE(CreateHardLinkW(wide("hard.json").c_str(), wide("state file.json").c_str(), nullptr));
  ASSERT_TRUE(link("way", L"\\??\\" + wide("Long Config Folder").wstring()));
  auto before = wf::stat(token, path("state file.json"));
  ASSERT_TRUE(before);

  wf::protect(wide("Long Config Folder"), {wide("state file.json"), wide("not there yet.json"), "Z:\\nowhere\\a", "\\\\server\\share\\a"});

  auto short_path = [&](const std::string &name) {
    wchar_t buffer[1024] {};
    GetShortPathNameW(wide(name).c_str(), buffer, 1024);
    return platf::to_utf8(buffer);
  };
  for (auto &folder : {path("Long Config Folder"), path("LONG config FOLDER"), path("Long Config Folder\\inner"), path("way"), path("way\\inner"), short_path("Long Config Folder")}) {
    SCOPED_TRACE(folder);
    expect_error(wf::list(token, folder, 0, 10), error_e::access_denied);
    expect_error(wf::open_upload(token, folder, "new.txt", 1, std::string(32, 'a')), error_e::access_denied);
  }
  for (auto &file : {path("Long Config Folder\\inner\\x.txt"), path("way\\inner\\x.txt"), path("state file.json"), path("STATE FILE.JSON"), path("hard.json"), short_path("state file.json")}) {
    SCOPED_TRACE(file);
    expect_error(wf::stat(token, file), error_e::access_denied);
    expect_error(wf::read(token, file, before->tag, 0, 10), error_e::access_denied);
  }
  expect_error(upload("state file.json", 1), error_e::access_denied);
  expect_error(upload("Not There Yet.json", 1), error_e::access_denied);

  EXPECT_TRUE(wf::stat(token, path("other.json")));
  EXPECT_TRUE(wf::stat(token, path("Long Config Folder 2\\x.txt")));
  EXPECT_TRUE(wf::list(token, path(), 0, 10));

  // Protected while an upload is running
  auto sink = upload("late.json", 0);
  ASSERT_TRUE(sink);
  wf::protect({}, {wide("late.json")});
  expect_error((*sink)->finish(), error_e::access_denied);
}

/// The check before the renaming must come while the file is still hidden.
TEST_F(FilesWindows, RefusedFinishLeavesTheFileHidden) {
  auto sink = upload("late.json", 0);
  ASSERT_TRUE(sink);
  wf::protect({}, {wide("late.json")});
  expect_error((*sink)->finish(), error_e::access_denied);
  auto files = names();
  ASSERT_EQ(files.size(), 1);
  auto file = wide(files[0]).wstring();
  EXPECT_TRUE(GetFileAttributesW(file.c_str()) & FILE_ATTRIBUTE_HIDDEN);
  EXPECT_EQ(GetFileAttributesW((file + L":Zone.Identifier").c_str()), INVALID_FILE_ATTRIBUTES);  // not touched at all
}

TEST_F(FilesWindows, ConfiguredFilesAreProtected) {
  auto log_file = config::sunshine.log_file;
  auto apps = config::stream.file_apps;
  auto restore = util::fail_guard([&]() {
    config::sunshine.log_file = log_file;
    config::stream.file_apps = apps;
  });
  for (auto name : {"my.log", "my.log.backup", "apps.json", "other.txt"}) {
    write(name, "x");
  }
  config::sunshine.log_file = path("my.log");
  config::stream.file_apps = "\\\\?\\" + path("apps.json");
  wf::protect_own_files();
  for (auto name : {"my.log", "my.log.backup", "apps.json"}) {
    SCOPED_TRACE(name);
    expect_error(wf::stat(token, path(name)), error_e::access_denied);
  }
  EXPECT_TRUE(wf::stat(token, path("other.txt")));
}

TEST_F(FilesWindows, WarnsAboutWhatCantBeProtected) {
  auto warned = [](const std::string &file) {
    return log_checker::line_contains("test_sunshine.log", "Files: can't protect \"" + file + "\"");
  };
  auto unique = std::to_string(GetTickCount64());
  auto share = "\\\\server\\share\\" + unique;
  auto device = "\\\\?\\GLOBALROOT\\" + unique;
  auto good = path("not there yet " + unique);
  wf::protect({}, {share, device, platf::from_utf8(good), ""});
  EXPECT_TRUE(warned(share));
  EXPECT_TRUE(warned(device));
  EXPECT_FALSE(warned(good));
  EXPECT_FALSE(warned(""));
}

namespace {
  /// Everything in a folder called "ram" is on another drive, one that doesn't know normalized names.
  DWORD WINAPI other_drive(HANDLE handle, LPWSTR out, DWORD size, DWORD flags) {
    std::wstring path(32768, L'\0');
    path.resize(GetFinalPathNameByHandleW(handle, path.data(), path.size(), flags));
    if (path.find(L"\\ram") != path.npos) {
      if (!(flags & FILE_NAME_OPENED)) {
        SetLastError(ERROR_INVALID_FUNCTION);
        return 0;
      }
      if (flags & VOLUME_NAME_NT) {
        path.replace(0, path.find(L'\\', 8), L"\\Device\\OpossumRam");
      }
    }
    if (path.size() >= size) {
      return path.size() + 1;
    }
    std::copy_n(path.c_str(), path.size() + 1, out);
    return path.size();
  }

  /// All drives are like that.
  DWORD WINAPI no_normalized_names(HANDLE handle, LPWSTR out, DWORD size, DWORD flags) {
    if (!(flags & FILE_NAME_OPENED)) {
      SetLastError(ERROR_INVALID_FUNCTION);
      return 0;
    }
    return GetFinalPathNameByHandleW(handle, out, size, flags);
  }
}  // namespace

TEST_F(FilesWindows, DriveWithoutNormalizedNames) {
  fs::create_directory(wide("conf"));
  write("conf\\x.txt", "secret");
  write("state.json", "secret");
  fs::create_directory(wide("ram"));
  write("ram\\a.txt", "abc");
  ASSERT_TRUE(CreateHardLinkW(wide("ram\\hard.json").c_str(), wide("state.json").c_str(), nullptr));
  wf::final_path_query = other_drive;
  wf::protect(wide("conf"), {wide("state.json")});

  EXPECT_TRUE(wf::stat(token, path("ram\\a.txt")));
  EXPECT_TRUE(wf::list(token, path("ram"), 0, 10));
  auto sink = wf::open_upload(token, path("ram"), "new.txt", 0, std::string(32, 'a'));
  ASSERT_TRUE(sink);
  EXPECT_TRUE((*sink)->finish());
  // Still known by what they are
  expect_error(wf::stat(token, path("ram\\hard.json")), error_e::access_denied);
  expect_error(wf::stat(token, path("conf\\x.txt")), error_e::access_denied);
}

TEST_F(FilesWindows, OwnDriveWithoutNormalizedNames) {
  fs::create_directory(wide("conf"));
  write("conf\\x.txt", "secret");
  write("a.txt", "abc");
  fs::create_directories(wide("ram\\conf"));
  write("ram\\a.txt", "abc");

  // Names on that drive can't be compared, so nothing on it is given out, but other drives work
  wf::final_path_query = other_drive;
  wf::protect(wide("ram\\conf"), {});
  expect_error(wf::stat(token, path("ram\\a.txt")), error_e::access_denied);
  EXPECT_TRUE(wf::stat(token, path("a.txt")));

  // Known by its full name first, and then no longer
  wf::final_path_query = no_normalized_names;
  wf::protect(wide("conf"), {});
  expect_error(wf::stat(token, path("conf\\x.txt")), error_e::access_denied);
  expect_error(wf::stat(token, path("a.txt")), error_e::access_denied);
  expect_error(wf::open_upload(token, path(), "new.txt", 0, std::string(32, 'a')), error_e::access_denied);
}

TEST(FilesWindowsToken, NoTokenNoAccess) {
  expect_error(wf::places({}), error_e::access_denied);
  expect_error(wf::list({}, "C:\\", 0, 1), error_e::access_denied);
  expect_error(wf::stat({}, "C:\\Windows\\win.ini"), error_e::access_denied);
  expect_error(wf::read({}, "C:\\Windows\\win.ini", "", 0, 1), error_e::access_denied);
  expect_error(wf::open_upload({}, "C:\\", "a.txt", 1, std::string(32, 'a')), error_e::access_denied);
  EXPECT_FALSE(wf::normal_user_token(nullptr));
}

namespace {
  void check_reduced(const wf::user_token_t &reduced) {
    ASSERT_TRUE(reduced);
    auto facts = wf::inspect_token(reduced.get());
    ASSERT_TRUE(facts);
    EXPECT_FALSE(facts->elevated);
    EXPECT_FALSE(facts->administrator);
    EXPECT_EQ(facts->integrity, (DWORD) SECURITY_MANDATORY_MEDIUM_RID);
    EXPECT_TRUE(deny_only_administrators(reduced.get()));
  }
}  // namespace

/// Works without elevation: Windows lets a limited token look at (not use) its elevated twin.
TEST(FilesWindowsToken, LinkedElevatedTokenIsReduced) {
  auto raw = process_token();
  TOKEN_LINKED_TOKEN linked {};
  DWORD size;
  auto found = GetTokenInformation(raw, TokenLinkedToken, &linked, sizeof(linked), &size);
  CloseHandle(raw);
  if (!found) {
    GTEST_SKIP() << "this user has no elevated token";
  }
  auto facts = wf::inspect_token(linked.LinkedToken);
  if (!facts || !facts->elevated) {
    CloseHandle(linked.LinkedToken);
    GTEST_SKIP() << "the linked token isn't an elevated one";
  }
  auto reduced = wf::normal_user_token(linked.LinkedToken);
  CloseHandle(linked.LinkedToken);
  check_reduced(reduced);
}

TEST_F(FilesWindows, ElevatedProcessTokenIsReduced) {
  auto raw = process_token();
  auto facts = wf::inspect_token(raw);
  CloseHandle(raw);
  ASSERT_TRUE(facts);
  if (!facts->elevated) {
    GTEST_SKIP() << "run the tests as administrator to check this";
  }
  check_reduced(token);  // made from this process's elevated token in SetUp
  expect_error(wf::list(token, "C:\\System Volume Information", 0, 1), error_e::access_denied);
}

#endif
