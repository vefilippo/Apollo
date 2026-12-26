/**
 * @file src/platform/windows/files.cpp
 * @brief Definitions for file access as the normal signed-in user.
 * @details Rules kept throughout: files are only opened while impersonating a normal-user token;
 *          every opened file or folder is checked to really be on a local disk before it is used;
 *          existing files are never replaced.
 */
// standard includes
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <format>
#include <utility>

// platform includes
#include <Windows.h>
#include <AclAPI.h>
#include <KnownFolders.h>
#include <sddl.h>
#include <ShlObj.h>
#include <winioctl.h>

// local includes
#include "files.h"
#include "misc.h"
#include "src/config.h"
#include "src/logging.h"
#include "src/platform/common.h"

using namespace std::literals;

namespace platf {
  HANDLE retrieve_users_token(bool elevated);
}  // namespace platf

namespace platf::files {
  using api::error_e;
  using api::result_t;

  decltype(&GetFinalPathNameByHandleW) final_path_query = GetFinalPathNameByHandleW;

  namespace {
    constexpr DWORD SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    constexpr int MAX_NUMBERED_NAMES = 10000;
    constexpr std::int64_t TICKS_PER_SECOND = 10'000'000;
    constexpr std::int64_t UNIX_EPOCH_TICKS = 116'444'736'000'000'000;

    class handle_t {
    public:
      handle_t() = default;

      explicit handle_t(HANDLE handle):
          handle(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {
      }

      handle_t(handle_t &&other) noexcept:
          handle(std::exchange(other.handle, nullptr)) {
      }

      handle_t &operator=(handle_t &&other) noexcept {
        std::swap(handle, other.handle);
        return *this;
      }

      ~handle_t() {
        if (handle) {
          CloseHandle(handle);
        }
      }

      HANDLE get() const {
        return handle;
      }

      explicit operator bool() const {
        return handle != nullptr;
      }

    private:
      HANDLE handle = nullptr;
    };

    /**
     * Acts as the user on this thread until the end of the scope, also when an exception leaves it.
     * Must not be nested: the inner one would end the outer one, so it refuses to start.
     */
    class impersonation_t {
    public:
      explicit impersonation_t(const user_token_t &token) {
        if (token && !active && ImpersonateLoggedOnUser(token.get())) {
          active = started = true;
          // No "insert a disk" windows for empty card readers
          SetThreadErrorMode(SEM_FAILCRITICALERRORS, &error_mode);
        }
      }

      impersonation_t(const impersonation_t &) = delete;
      impersonation_t &operator=(const impersonation_t &) = delete;

      ~impersonation_t() {
        if (!started) {
          return;
        }
        active = false;
        SetThreadErrorMode(error_mode, nullptr);
        if (!RevertToSelf()) {
          // The thread is stuck with an unknown identity. The only safe thing to do is stop.
          BOOST_LOG(fatal) << "Failed to revert to self after impersonation: "sv << GetLastError();
          std::abort();
        }
      }

      explicit operator bool() const {
        return started;
      }

    private:
      static thread_local bool active;
      bool started = false;
      DWORD error_mode = 0;
    };

    thread_local bool impersonation_t::active = false;

    error_e to_error(DWORD code) {
      switch (code) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_DRIVE:
        case ERROR_NOT_READY:
        case ERROR_NO_MEDIA_IN_DRIVE:
        case ERROR_DELETE_PENDING:
        case ERROR_DIRECTORY:
          return error_e::not_found;
        case ERROR_ACCESS_DENIED:
        case ERROR_PRIVILEGE_NOT_HELD:
        case ERROR_BAD_IMPERSONATION_LEVEL:
        case ERROR_WRITE_PROTECT:
        case ERROR_VIRUS_INFECTED:
          return error_e::access_denied;
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
          return error_e::in_use;
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL:
        case ERROR_DISK_QUOTA_EXCEEDED:
        case ERROR_FILE_TOO_LARGE:
          return error_e::disk_full;
        case ERROR_INVALID_NAME:
        case ERROR_BAD_PATHNAME:
        case ERROR_FILENAME_EXCED_RANGE:
        case ERROR_CANT_RESOLVE_FILENAME:
        case ERROR_CANT_ACCESS_FILE:
        case ERROR_INVALID_REPARSE_DATA:
        case ERROR_REPARSE_TAG_INVALID:
        case ERROR_REPARSE_TAG_MISMATCH:
        case ERROR_SYMLINK_CLASS_DISABLED:
        case ERROR_SYMLINK_NOT_SUPPORTED:
          return error_e::bad_path;
        default:
          return error_e::failed;
      }
    }

    std::unexpected<error_e> last_error() {
      return std::unexpected(to_error(GetLastError()));
    }

    bool drive_letter(wchar_t c) {
      return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
    }

    UINT drive_type(wchar_t letter) {
      const wchar_t root[] {letter, L':', L'\\', 0};
      return GetDriveTypeW(root);
    }

    /// The form that Windows uses as it is: no length limit, device names or other rewriting.
    std::wstring verbatim(const std::string &path) {
      return L"\\\\?\\" + from_utf8(path);
    }

    std::string join(const std::string &dir, const std::string &name) {
      return dir.ends_with('\\') ? dir + name : dir + '\\' + name;
    }

    // Only in the driver kit headers
    struct reparse_data_t {
      ULONG tag;
      USHORT length;
      USHORT reserved;
      USHORT target_offset;
      USHORT target_length;
      USHORT print_offset;
      USHORT print_length;

      union {
        struct {
          ULONG flags;
          WCHAR names[1];
        } symlink;

        struct {
          WCHAR names[1];
        } mount_point;
      };
    };

    /**
     * The path that a link target or drive definition in the kernel's form (`\??\...`) stands for,
     * or bad_path if that isn't on a local drive.
     */
    result_t<std::wstring> from_kernel_form(std::wstring_view target) {
      if (!target.starts_with(L"\\??\\")) {
        return std::unexpected(error_e::bad_path);
      }
      target.remove_prefix(4);

      auto root = target.substr(0, target.find(L'\\'));
      bool volume = root.starts_with(L"Volume{") && root.ends_with(L'}');
      bool drive = root.size() == 2 && drive_letter(root[0]) && root[1] == L':';
      if (!volume && !drive) {
        return std::unexpected(error_e::bad_path);
      }
      return L"\\\\?\\" + std::wstring {target};
    }

    /// Put a path together again after replacing its beginning.
    std::wstring with_rest(std::wstring path, std::wstring_view rest) {
      while (path.ends_with(L'\\')) {
        path.pop_back();
      }
      path += rest;
      if (path.find(L'\\', 4) == path.npos) {
        path += L'\\';  // a root needs it
      }
      return path;
    }

    /**
     * Where a symbolic link or junction points, or std::nullopt if this isn't one.
     * Reads the link itself without following it, so nothing is sent anywhere.
     */
    result_t<std::optional<std::wstring>> link_target(const std::wstring &link) {
      handle_t handle {CreateFileW(link.c_str(), FILE_READ_ATTRIBUTES, SHARE_ALL, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
      if (!handle) {
        return last_error();
      }

      alignas(reparse_data_t) std::array<std::byte, MAXIMUM_REPARSE_DATA_BUFFER_SIZE> buffer {};
      DWORD size;
      if (!DeviceIoControl(handle.get(), FSCTL_GET_REPARSE_POINT, nullptr, 0, buffer.data(), buffer.size(), &size, nullptr)) {
        return last_error();
      }

      auto data = reinterpret_cast<const reparse_data_t *>(buffer.data());
      const WCHAR *names;
      bool relative = false;
      if (data->tag == IO_REPARSE_TAG_SYMLINK) {
        names = data->symlink.names;
        relative = data->symlink.flags & 1;  // SYMLINK_FLAG_RELATIVE
      } else if (data->tag == IO_REPARSE_TAG_MOUNT_POINT) {
        names = data->mount_point.names;
      } else if (IsReparseTagNameSurrogate(data->tag)) {
        return std::unexpected(error_e::bad_path);  // some other kind of link
      } else {
        return std::nullopt;  // cloud placeholder, compressed file...
      }

      auto names_start = (std::size_t) ((const std::byte *) names - buffer.data());
      if (names_start + data->target_offset + data->target_length > size) {
        return std::unexpected(error_e::bad_path);
      }
      std::wstring_view target {names + data->target_offset / sizeof(WCHAR), data->target_length / sizeof(WCHAR)};

      if (!relative) {
        auto path = from_kernel_form(target);
        if (!path) {
          return std::unexpected(path.error());
        }
        return *path;
      }

      // Relative to the folder of the link, or to its drive with a leading backslash
      auto root_end = link.find(L'\\', 4);
      auto path = link.substr(0, target.starts_with(L'\\') ? root_end : link.rfind(L'\\'));
      while (!target.empty()) {
        auto end = target.find(L'\\');
        auto part = target.substr(0, end);
        target.remove_prefix(end == target.npos ? target.size() : end + 1);
        if (part == L"..") {
          if (path.size() > root_end) {
            path.resize(path.rfind(L'\\'));
          }
        } else if (!part.empty() && part != L".") {
          path += L'\\';
          path += part;
        }
      }
      return with_rest(path, L"");
    }

    /**
     * Resolve every link on the way to a file, one step at a time, and refuse it if any step leads
     * away from the local drives. The file system isn't asked to follow a link before that is known.
     */
    std::optional<error_e> check_way(std::wstring path) {
      constexpr int MAX_STEPS = 64;

      for (int step = 0; step < MAX_STEPS; ++step) {
        auto root_end = path.find(L'\\', 4);

        if (root_end == 6 && path[5] == L':') {
          const wchar_t drive[] {path[4], L':', 0};
          wchar_t device[1024] {};
          if (!QueryDosDeviceW(drive, device, 1023)) {
            return error_e::not_found;
          }
          std::wstring_view target {device};
          if (target.starts_with(L"\\??\\")) {
            // Made with "subst": a folder posing as a drive
            auto folder = from_kernel_form(target);
            if (!folder) {
              return folder.error();
            }
            path = with_rest(*folder, path.substr(root_end));
            continue;
          }
          for (auto network : {L"\\Device\\Mup"sv, L"\\Device\\LanmanRedirector"sv, L"\\Device\\WebDavRedirector"sv}) {
            if (target.starts_with(network)) {
              return error_e::bad_path;
            }
          }
          switch (drive_type(path[4])) {
            case DRIVE_FIXED:
            case DRIVE_REMOVABLE:
            case DRIVE_CDROM:
            case DRIVE_RAMDISK:
              break;
            case DRIVE_NO_ROOT_DIR:
              return error_e::not_found;
            default:
              return error_e::bad_path;
          }
        }

        bool followed = false;
        for (auto end = root_end; end != path.npos && end + 1 < path.size();) {
          end = path.find(L'\\', end + 1);
          auto part = path.substr(0, end);
          auto attributes = GetFileAttributesW(part.c_str());
          if (attributes == INVALID_FILE_ATTRIBUTES) {
            return to_error(GetLastError());
          }
          if (!(attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
          }
          auto target = link_target(part);
          if (!target) {
            return target.error();
          }
          if (*target) {
            path = with_rest(**target, end == path.npos ? L""sv : std::wstring_view {path}.substr(end));
            followed = true;
            break;
          }
        }
        if (!followed) {
          return std::nullopt;
        }
      }
      return error_e::bad_path;  // links in a circle
    }

  }  // namespace

  std::optional<error_e> check_before_open(const std::string &path) {
    if (!api::valid_path(path)) {
      return error_e::bad_path;
    }
    return check_way(verbatim(path));
  }

  namespace {
    /// Where an open file or folder really is; empty if that isn't on a drive letter.
    std::wstring final_path(HANDLE handle) {
      for (DWORD flags : {FILE_NAME_NORMALIZED, FILE_NAME_OPENED}) {
        std::wstring path(1024, L'\0');
        auto length = final_path_query(handle, path.data(), path.size(), flags | VOLUME_NAME_DOS);
        if (length >= path.size()) {
          path.resize(length + 1);
          length = final_path_query(handle, path.data(), path.size(), flags | VOLUME_NAME_DOS);
        }
        if (length == 0 || length >= path.size()) {
          continue;
        }
        path.resize(length);
        if (path.size() >= 7 && path.starts_with(L"\\\\?\\") && drive_letter(path[4]) && path[5] == L':' && path[6] == L'\\') {
          return path;
        }
        return {};
      }
      return {};
    }
  }  // namespace

  std::optional<error_e> check_opened(HANDLE handle) {
    if (GetFileType(handle) != FILE_TYPE_DISK) {
      return error_e::bad_path;
    }
    FILE_REMOTE_PROTOCOL_INFO remote;
    if (GetFileInformationByHandleEx(handle, FileRemoteProtocolInfo, &remote, sizeof(remote))) {
      return error_e::bad_path;  // only answered for network files
    }
    auto path = final_path(handle);
    if (path.empty() || drive_type(path[4]) == DRIVE_REMOTE) {
      return error_e::bad_path;
    }
    return std::nullopt;
  }

  namespace {
    struct volume_path_t {
      std::wstring path;  ///< Empty if unknown
      bool normalized;  ///< Whether it has long names and is the same whatever way led there
    };

    /// The volume's own name for a file or folder. Some RAM disks and user-made drives can't normalize it.
    volume_path_t volume_path(HANDLE handle) {
      for (DWORD flags : {FILE_NAME_NORMALIZED, FILE_NAME_OPENED}) {
        std::wstring path(32768, L'\0');
        auto length = final_path_query(handle, path.data(), path.size(), flags | VOLUME_NAME_NT);
        if (length == 0 || length >= path.size()) {
          continue;
        }
        path.resize(length);
        while (path.ends_with(L'\\')) {
          path.pop_back();
        }
        return {path, flags == FILE_NAME_NORMALIZED};
      }
      return {};
    }

    /// The `\Device\Name` that a volume_path() starts with; empty if it doesn't.
    std::wstring_view device_of(std::wstring_view path) {
      constexpr auto start = L"\\Device\\"sv;
      if (!path.starts_with(start)) {
        return {};
      }
      return path.substr(0, path.find(L'\\', start.size()));
    }

    bool same_text(std::wstring_view a, std::wstring_view b) {
      return a.size() == b.size() && CompareStringOrdinal(a.data(), a.size(), b.data(), b.size(), TRUE) == CSTR_EQUAL;
    }

    std::optional<FILE_ID_INFO> file_id(HANDLE handle) {
      FILE_ID_INFO id {};
      if (GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof(id))) {
        return id;
      }
      BY_HANDLE_FILE_INFORMATION info;  // FAT and exFAT
      if (GetFileInformationByHandle(handle, &info)) {
        id = {};
        id.VolumeSerialNumber = info.dwVolumeSerialNumber;
        std::memcpy(&id.FileId, &info.nFileIndexHigh, sizeof(DWORD) * 2);
        return id;
      }
      return std::nullopt;
    }

    std::filesystem::path protected_folder;
    std::vector<std::filesystem::path> protected_files;

    /**
     * The protected files as they are at this moment; they can be replaced while the program runs.
     * Must be made before impersonating, because the user may not be allowed to look at them.
     */
    class guard_t {
    public:
      guard_t() {
        if (!protected_folder.empty()) {
          add(protected_folder, true);
        }
        for (auto &file : protected_files) {
          if (!file.empty()) {
            add(file, false);
          }
        }
      }

      /// What couldn't be found out, so that it isn't protected.
      const std::vector<std::filesystem::path> &unprotected() const {
        return unknown;
      }

      bool refuses(HANDLE handle) const {
        if (refuse_all) {
          return true;
        }
        if (nothing()) {
          return false;
        }
        auto path = comparable_path(handle);
        auto id = file_id(handle);
        if (!path || !id) {
          return true;  // can't tell
        }
        return refuses_path(*path) || std::ranges::any_of(ids, [&](const FILE_ID_INFO &other) {
                 return std::memcmp(&*id, &other, sizeof(other)) == 0;
               });
      }

      /// Whether this name in an open folder is a protected file, also one that doesn't exist now.
      bool refuses_name(HANDLE folder, const std::wstring &name) const {
        if (refuse_all) {
          return true;
        }
        if (nothing()) {
          return false;
        }
        auto path = comparable_path(folder);
        return !path || refuses_path(*path + L'\\' + name);
      }

    private:
      bool nothing() const {
        return folders.empty() && files.empty();
      }

      /**
       * A path to compare with the protected ones, or std::nullopt if it can't be compared.
       * One that isn't normalized may be another name for something protected, so it is only good
       * enough on a volume that has nothing protected.
       */
      std::optional<std::wstring> comparable_path(HANDLE handle) const {
        auto found = volume_path(handle);
        auto device = device_of(found.path);
        if (device.empty()) {
          return std::nullopt;
        }
        auto here = [&](const std::wstring &other) {
          return same_text(device, device_of(other));
        };
        if (std::ranges::any_of(closed_volumes, here)) {
          return std::nullopt;
        }
        if (!found.normalized && (std::ranges::any_of(folders, here) || std::ranges::any_of(files, here))) {
          return std::nullopt;
        }
        return found.path;
      }

      bool refuses_path(std::wstring_view path) const {
        for (auto &folder : folders) {
          if (path.size() >= folder.size() && same_text(path.substr(0, folder.size()), folder) && (path.size() == folder.size() || path[folder.size()] == L'\\')) {
            return true;
          }
        }
        return std::ranges::any_of(files, [&](const std::wstring &file) {
          return same_text(path, file);
        });
      }

      void add(std::filesystem::path path, bool folder) {
        auto text = path.make_preferred().wstring();
        if (text.starts_with(L"\\\\?\\") && text.size() > 6 && drive_letter(text[4]) && text[5] == L':') {
          text.erase(0, 4);
        }
        if (text.starts_with(L"\\\\")) {
          unknown.push_back(path);  // a network share or device; absolute() would make it a folder on C:
          return;
        }
        std::error_code ec;
        auto full = std::filesystem::absolute(text, ec).lexically_normal().make_preferred().wstring();
        if (ec || full.size() < 3 || full[1] != L':') {
          unknown.push_back(path);
          return;
        }
        // What doesn't exist yet is known by its nearest folder that does
        std::wstring missing;
        while (true) {
          handle_t handle {CreateFileW((L"\\\\?\\" + full).c_str(), FILE_READ_ATTRIBUTES, SHARE_ALL, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
          if (handle) {
            auto real = volume_path(handle.get());
            auto id = file_id(handle.get());
            auto device = device_of(real.path);
            if (device.empty() || !id) {
              refuse_all = true;
              return;
            }
            if (!real.normalized) {
              closed_volumes.emplace_back(device);
            }
            (folder ? folders : files).push_back(real.path + missing);
            if (missing.empty()) {
              ids.push_back(*id);
            }
            return;
          }
          auto code = GetLastError();
          if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PATH_NOT_FOUND && code != ERROR_NOT_READY && code != ERROR_INVALID_DRIVE) {
            if (GetDriveTypeW(full.substr(0, 3).c_str()) == DRIVE_REMOTE) {
              unknown.push_back(path);
              return;
            }
            // Better no file transfer than one that gives these away
            BOOST_LOG(warning) << "Files: refusing everything, because "sv << to_utf8(full) << " can't be checked: "sv << code;
            refuse_all = true;
            return;
          }
          auto slash = full.rfind(L'\\');
          if (slash == full.npos || slash < 3) {
            if (full.size() <= 3) {
              unknown.push_back(path);  // no such drive
              return;
            }
            missing = L'\\' + full.substr(3) + missing;
            full.resize(3);
            continue;
          }
          missing = full.substr(slash) + missing;
          full.resize(slash);
        }
      }

      std::vector<std::wstring> folders;
      std::vector<std::wstring> files;
      std::vector<FILE_ID_INFO> ids;
      std::vector<std::wstring> closed_volumes;  ///< With something protected whose full name is unknown
      std::vector<std::filesystem::path> unknown;
      bool refuse_all = false;
    };

    struct opened_t {
      handle_t handle;
      BY_HANDLE_FILE_INFORMATION info;

      std::uint64_t size() const {
        return ((std::uint64_t) info.nFileSizeHigh << 32) | info.nFileSizeLow;
      }

      std::int64_t modified() const {
        return ((std::int64_t) info.ftLastWriteTime.dwHighDateTime << 32) | info.ftLastWriteTime.dwLowDateTime;
      }

      std::string tag() const {
        return api::make_tag(size(), modified());
      }
    };

    /// Open an existing file or folder. Must be called while impersonating.
    result_t<opened_t> open_existing(const guard_t &guard, const std::string &path, DWORD access, bool folder) {
      if (auto error = check_before_open(path)) {
        return std::unexpected(*error);
      }

      opened_t opened;
      // SECURITY_IDENTIFICATION: a pipe behind a link must not get to act as the user
      opened.handle = handle_t {CreateFileW(verbatim(path).c_str(), access, SHARE_ALL, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr)};
      if (!opened.handle) {
        return last_error();
      }
      if (auto error = check_opened(opened.handle.get())) {
        return std::unexpected(*error);
      }
      if (guard.refuses(opened.handle.get())) {
        return std::unexpected(error_e::access_denied);
      }
      if (!GetFileInformationByHandle(opened.handle.get(), &opened.info)) {
        return last_error();
      }
      if (!!(opened.info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != folder) {
        return std::unexpected(error_e::not_found);
      }
      return opened;
    }

    template<class T>
    std::vector<std::byte> token_info(HANDLE token, TOKEN_INFORMATION_CLASS what) {
      DWORD size = 0;
      GetTokenInformation(token, what, nullptr, 0, &size);
      std::vector<std::byte> buffer(std::max<std::size_t>(size, sizeof(T)));
      if (!GetTokenInformation(token, what, buffer.data(), buffer.size(), &size)) {
        buffer.clear();
      }
      return buffer;
    }

    /// Groups that give more than a normal user's rights.
    bool powerful_group(PSID sid) {
      if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
        return true;
      }

      auto authority = GetSidIdentifierAuthority(sid)->Value[5];
      auto count = *GetSidSubAuthorityCount(sid);
      if (authority != 5 || count == 0) {
        return false;
      }
      auto first = *GetSidSubAuthority(sid, 0);
      auto last = *GetSidSubAuthority(sid, count - 1);

      if (first == SECURITY_BUILTIN_DOMAIN_RID && count == 2) {
        switch (last) {
          case DOMAIN_ALIAS_RID_POWER_USERS:
          case DOMAIN_ALIAS_RID_ACCOUNT_OPS:
          case DOMAIN_ALIAS_RID_SYSTEM_OPS:
          case DOMAIN_ALIAS_RID_PRINT_OPS:
          case DOMAIN_ALIAS_RID_BACKUP_OPS:
          case DOMAIN_ALIAS_RID_REPLICATOR:
          case DOMAIN_ALIAS_RID_NETWORK_CONFIGURATION_OPS:
            return true;
          default:
            return false;
        }
      }
      if (first == SECURITY_NT_NON_UNIQUE) {
        switch (last) {
          case DOMAIN_GROUP_RID_ADMINS:
          case DOMAIN_GROUP_RID_CONTROLLERS:
          case DOMAIN_GROUP_RID_CERT_ADMINS:
          case DOMAIN_GROUP_RID_SCHEMA_ADMINS:
          case DOMAIN_GROUP_RID_ENTERPRISE_ADMINS:
          case DOMAIN_GROUP_RID_POLICY_ADMINS:
            return true;
          default:
            return false;
        }
      }
      return count == 1 && first == 114;  // local account and member of Administrators
    }

    user_token_t own(HANDLE handle) {
      return user_token_t {handle, [](void *handle) {
                             if (handle) {
                               CloseHandle(handle);
                             }
                           }};
    }

    /// New files belong to the user, not to Administrators, and the user can open them.
    bool set_file_defaults(HANDLE token) {
      auto user_info = token_info<TOKEN_USER>(token, TokenUser);
      if (user_info.empty()) {
        return false;
      }
      auto user = reinterpret_cast<TOKEN_USER *>(user_info.data())->User.Sid;

      TOKEN_OWNER owner {user};
      if (!SetTokenInformation(token, TokenOwner, &owner, sizeof(owner))) {
        return false;
      }

      std::array<std::byte, SECURITY_MAX_SID_SIZE> system;
      DWORD system_size = system.size();
      if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &system_size)) {
        return false;
      }

      EXPLICIT_ACCESSW access[2] {};
      for (auto &entry : access) {
        entry.grfAccessPermissions = GENERIC_ALL;
        entry.grfAccessMode = SET_ACCESS;
        entry.grfInheritance = NO_INHERITANCE;
      }
      BuildTrusteeWithSidW(&access[0].Trustee, user);
      BuildTrusteeWithSidW(&access[1].Trustee, system.data());

      PACL acl = nullptr;
      if (SetEntriesInAclW(2, access, nullptr, &acl) != ERROR_SUCCESS) {
        return false;
      }
      TOKEN_DEFAULT_DACL dacl {acl};
      auto done = SetTokenInformation(token, TokenDefaultDacl, &dacl, sizeof(dacl) + acl->AclSize);
      LocalFree(acl);
      return done;
    }

    user_token_t reduce(HANDLE token) {
      auto groups_info = token_info<TOKEN_GROUPS>(token, TokenGroups);
      if (groups_info.empty()) {
        return {};
      }
      auto groups = reinterpret_cast<TOKEN_GROUPS *>(groups_info.data());
      std::vector<SID_AND_ATTRIBUTES> disable;
      for (DWORD i = 0; i < groups->GroupCount; ++i) {
        if (powerful_group(groups->Groups[i].Sid)) {
          disable.push_back({groups->Groups[i].Sid, 0});
        }
      }

      HANDLE handle = nullptr;
      if (!CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, disable.size(), disable.data(), 0, nullptr, 0, nullptr, &handle)) {
        BOOST_LOG(warning) << "Files: couldn't derive a normal user's token: "sv << GetLastError();
        return {};
      }
      auto reduced = own(handle);

      std::array<std::byte, SECURITY_MAX_SID_SIZE> medium;
      DWORD medium_size = medium.size();
      TOKEN_MANDATORY_LABEL label {{medium.data(), SE_GROUP_INTEGRITY}};
      if (
        !CreateWellKnownSid(WinMediumLabelSid, nullptr, medium.data(), &medium_size) ||
        !SetTokenInformation(handle, TokenIntegrityLevel, &label, sizeof(label) + medium_size) ||
        !set_file_defaults(handle)
      ) {
        BOOST_LOG(warning) << "Files: couldn't limit the derived user token: "sv << GetLastError();
        return {};
      }
      return reduced;
    }

    /// Windows allows names that aren't valid UTF-16; those have no UTF-8 form to ask for them by.
    bool well_formed(std::wstring_view text) {
      for (std::size_t i = 0; i < text.size(); ++i) {
        if (IS_HIGH_SURROGATE(text[i]) && i + 1 < text.size() && IS_LOW_SURROGATE(text[i + 1])) {
          ++i;
        } else if (text[i] >= HIGH_SURROGATE_START && text[i] <= LOW_SURROGATE_END) {
          return false;
        }
      }
      return true;
    }

    std::string drive_label(wchar_t letter, const wchar_t *volume_name) {
      auto drive = std::string {(char) letter} + ':';
      return *volume_name ? std::format("{} ({})", to_utf8(volume_name), drive) : drive;
    }

    /// Remove what a crash left behind in a folder, given its final path.
    void remove_stale_uploads(const std::wstring &folder) {
      FILETIME now_time;
      GetSystemTimeAsFileTime(&now_time);
      auto now = ((std::int64_t) now_time.dwHighDateTime << 32) | now_time.dwLowDateTime;
      auto max_age = std::chrono::duration_cast<std::chrono::seconds>(api::STALE_TEMP_AGE).count() * TICKS_PER_SECOND;

      auto prefix = from_utf8(api::TEMP_PREFIX);
      auto suffix = from_utf8(api::TEMP_SUFFIX);
      WIN32_FIND_DATAW found;
      auto search = FindFirstFileW((folder + prefix + L"*" + suffix).c_str(), &found);
      if (search == INVALID_HANDLE_VALUE) {
        return;
      }
      do {
        // Exactly our own form, which no upload can have as its name, so nothing of the user's is
        // taken for a leftover. Not only hidden ones: a crash can come just before the renaming,
        // when the file is visible already.
        constexpr DWORD unlike_ours = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
        if (!well_formed(found.cFileName) || !api::temp_name(to_utf8(found.cFileName)) || (found.dwFileAttributes & unlike_ours)) {
          continue;
        }
        auto modified = ((std::int64_t) found.ftLastWriteTime.dwHighDateTime << 32) | found.ftLastWriteTime.dwLowDateTime;
        if (now - modified > max_age) {
          DeleteFileW((folder + found.cFileName).c_str());  // fails for one that is still open
        }
      } while (FindNextFileW(search, &found));
      FindClose(search);
    }

    class file_sink_t: public api::sink_t {
    public:
      file_sink_t(user_token_t token, handle_t file, std::string dir, std::string name):
          token(std::move(token)),
          file(std::move(file)),
          dir(std::move(dir)),
          name(std::move(name)) {
      }

      ~file_sink_t() override {
        remove();
      }

      std::optional<error_e> write(std::uint64_t offset, std::string_view bytes) override {
        while (!bytes.empty()) {
          OVERLAPPED at {};
          at.Offset = (DWORD) offset;
          at.OffsetHigh = (DWORD) (offset >> 32);
          DWORD written = 0;
          if (!WriteFile(file.get(), bytes.data(), bytes.size(), &written, &at)) {
            return to_error(GetLastError());
          }
          if (written == 0) {
            return error_e::failed;
          }
          bytes.remove_prefix(written);
          offset += written;
        }
        return std::nullopt;
      }

      result_t<api::finished_t> finish() override {
        guard_t guard;
        impersonation_t user {token};
        if (!user) {
          return std::unexpected(error_e::access_denied);
        }

        auto temp = final_path(file.get());
        if (temp.empty()) {
          return std::unexpected(error_e::bad_path);
        }
        auto folder = temp.substr(0, temp.rfind(L'\\') + 1);
        handle_t open_folder {CreateFileW(folder.c_str(), FILE_READ_ATTRIBUTES, SHARE_ALL, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
        if (!open_folder) {
          return last_error();
        }
        if (guard.refuses(open_folder.get()) || guard.refuses_name(open_folder.get(), from_utf8(name))) {
          return std::unexpected(error_e::access_denied);
        }

        if (auto error = mark_from_internet(temp)) {
          return std::unexpected(*error);
        }
        if (!set_attributes(FILE_ATTRIBUTE_ARCHIVE)) {
          return last_error();
        }
        DWORD code = ERROR_ALREADY_EXISTS;
        for (int n = 0; n < MAX_NUMBERED_NAMES; ++n) {
          auto used_name = api::numbered_name(name, n);
          if (n > 0 && guard.refuses_name(open_folder.get(), from_utf8(used_name))) {
            continue;
          }
          code = rename(folder + from_utf8(used_name));
          if (code == ERROR_SUCCESS) {
            file = {};
            return api::finished_t {used_name, join(dir, used_name)};
          }
          if (code != ERROR_ALREADY_EXISTS && code != ERROR_FILE_EXISTS) {
            break;
          }
        }
        set_attributes(FILE_ATTRIBUTE_HIDDEN);
        return std::unexpected(to_error(code));
      }

      void discard(api::end_e) override {
        remove();
      }

    private:
      // Uses only the open handle, so it needs no impersonation.
      void remove() {
        if (!file) {
          return;
        }
        FILE_DISPOSITION_INFO disposition {TRUE};
        auto delete_file = [&]() {
          return SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
        };
        // At shutdown the disk calls of this thread may be cancelled, which was meant for an earlier one
        if (!delete_file() && (GetLastError() != ERROR_OPERATION_ABORTED || !delete_file())) {
          BOOST_LOG(warning) << "Files: couldn't remove an unfinished upload: "sv << GetLastError();
        }
        file = {};
      }

      bool set_attributes(DWORD attributes) {
        FILE_BASIC_INFO info {};  // zero times mean "leave as it is"
        info.FileAttributes = attributes;
        return SetFileInformationByHandle(file.get(), FileBasicInfo, &info, sizeof(info));
      }

      /// Checks for an existing file and renames in one atomic step.
      DWORD rename(const std::wstring &target) {
        auto bytes = target.size() * sizeof(wchar_t);
        std::vector<std::max_align_t> buffer((sizeof(FILE_RENAME_INFO) + bytes) / sizeof(std::max_align_t) + 1);
        auto info = reinterpret_cast<FILE_RENAME_INFO *>(buffer.data());
        info->ReplaceIfExists = FALSE;
        info->RootDirectory = nullptr;
        info->FileNameLength = bytes;
        std::copy(target.begin(), target.end(), info->FileName);
        if (SetFileInformationByHandle(file.get(), FileRenameInfo, info, sizeof(FILE_RENAME_INFO) + bytes)) {
          return ERROR_SUCCESS;
        }
        return GetLastError();
      }

      /// Windows warns before running a program that has this mark.
      std::optional<error_e> mark_from_internet(const std::wstring &temp) {
        DWORD flags = 0;
        if (GetVolumeInformationByHandleW(file.get(), nullptr, 0, nullptr, nullptr, &flags, nullptr, 0) && !(flags & FILE_NAMED_STREAMS)) {
          return std::nullopt;  // FAT or exFAT
        }
        handle_t stream {CreateFileW((temp + L":Zone.Identifier").c_str(), GENERIC_WRITE, SHARE_ALL, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
        constexpr auto mark = "[ZoneTransfer]\r\nZoneId=3\r\n"sv;
        DWORD written = 0;
        if (!stream || !WriteFile(stream.get(), mark.data(), mark.size(), &written, nullptr) || written != mark.size()) {
          return to_error(GetLastError());
        }
        return std::nullopt;
      }

      user_token_t token;
      handle_t file;
      std::string dir;
      std::string name;
    };
  }  // namespace

  result_t<token_facts_t> inspect_token(HANDLE token) {
    token_facts_t facts {};
    DWORD size;

    TOKEN_ELEVATION elevation;
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) || !GetTokenInformation(token, TokenElevationType, &facts.elevation_type, sizeof(facts.elevation_type), &size)) {
      return std::unexpected(error_e::failed);
    }
    facts.elevated = elevation.TokenIsElevated;

    auto user = token_info<TOKEN_USER>(token, TokenUser);
    auto groups_info = token_info<TOKEN_GROUPS>(token, TokenGroups);
    auto label = token_info<TOKEN_MANDATORY_LABEL>(token, TokenIntegrityLevel);
    if (user.empty() || groups_info.empty() || label.empty()) {
      return std::unexpected(error_e::failed);
    }

    auto user_sid = reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid;
    facts.service_account = IsWellKnownSid(user_sid, WinLocalSystemSid) || IsWellKnownSid(user_sid, WinLocalServiceSid) || IsWellKnownSid(user_sid, WinNetworkServiceSid);

    auto groups = reinterpret_cast<TOKEN_GROUPS *>(groups_info.data());
    for (DWORD i = 0; i < groups->GroupCount; ++i) {
      auto &group = groups->Groups[i];
      if (IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) && (group.Attributes & SE_GROUP_ENABLED) && !(group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY)) {
        facts.administrator = true;
      }
    }

    auto label_sid = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(label.data())->Label.Sid;
    facts.integrity = *GetSidSubAuthority(label_sid, *GetSidSubAuthorityCount(label_sid) - 1);
    return facts;
  }

  bool must_reduce(const token_facts_t &facts) {
    return facts.elevated || facts.elevation_type == TokenElevationTypeFull || facts.administrator || facts.integrity >= SECURITY_MANDATORY_HIGH_RID;
  }

  user_token_t normal_user_token(HANDLE token) {
    auto facts = inspect_token(token);
    if (!facts || facts->service_account) {
      return {};
    }

    // A copy with full access to change it; not possible for a token that only identifies a user
    HANDLE copy = nullptr;
    DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &copy);
    auto source = own(copy);

    if (!must_reduce(*facts)) {
      return source;
    }

    auto reduced = reduce(source ? source.get() : token);
    if (!reduced) {
      return {};
    }
    // Trust only what the new token says about itself
    auto now = inspect_token(reduced.get());
    if (!now || now->elevated || now->administrator || now->integrity > SECURITY_MANDATORY_MEDIUM_PLUS_RID) {
      BOOST_LOG(warning) << "Files: the derived user token still has too many rights"sv;
      return {};
    }
    return reduced;
  }

  result_t<user_token_t> console_user_token() {
    auto raw = own(retrieve_users_token(false));
    if (!raw) {
      return std::unexpected(error_e::no_user);
    }
    auto token = normal_user_token(raw.get());
    if (!token) {
      return std::unexpected(error_e::access_denied);
    }
    return token;
  }

  std::string user_id(const user_token_t &token) {
    auto user = token_info<TOKEN_USER>(token.get(), TokenUser);
    wchar_t *text = nullptr;
    if (user.empty() || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid, &text)) {
      return {};
    }
    auto id = to_utf8(text);
    LocalFree(text);
    return id;
  }

  void protect(const std::filesystem::path &folder, const std::vector<std::filesystem::path> &files) {
    protected_folder = folder;
    protected_files = files;

    guard_t guard;
    for (auto &path : guard.unprotected()) {
      BOOST_LOG(warning) << "Files: can't protect \""sv << to_utf8(path.wstring()) << "\" from being read or replaced by paired devices"sv;
    }
  }

  void protect_own_files() {
    protect(
      platf::appdata(),
      {
        config::nvhttp.file_state,
        config::nvhttp.pkey,
        config::nvhttp.cert,
        config::sunshine.credentials_file,
        config::sunshine.config_file,
        config::sunshine.log_file,
        config::sunshine.log_file.empty() ? "" : config::sunshine.log_file + ".backup",  // made by logging::init()
        config::stream.file_apps,
      }
    );
  }

  result_t<std::vector<api::place_t>> places(const user_token_t &token) {
    if (!token) {
      return std::unexpected(error_e::access_denied);
    }

    // Asked with the user's token but as ourselves: the function doesn't support impersonation
    std::vector<api::place_t> folders;
    const std::pair<const char *, const KNOWNFOLDERID *> known[] {
      {"desktop", &FOLDERID_Desktop},
      {"documents", &FOLDERID_Documents},
      {"downloads", &FOLDERID_Downloads},
      {"pictures", &FOLDERID_Pictures},
      {"videos", &FOLDERID_Videos},
      {"music", &FOLDERID_Music},
    };
    for (auto &[kind, id] : known) {
      PWSTR wide = nullptr;
      // DONT_VERIFY: Windows would contact the server of a folder that was moved to a network share
      if (SUCCEEDED(SHGetKnownFolderPath(*id, KF_FLAG_DONT_VERIFY, token.get(), &wide)) && well_formed(wide)) {
        auto path = to_utf8(wide);
        folders.push_back({kind, path, path.substr(path.rfind('\\') + 1)});
      }
      CoTaskMemFree(wide);
    }

    guard_t guard;
    impersonation_t user {token};
    if (!user) {
      return std::unexpected(error_e::access_denied);
    }

    std::vector<api::place_t> places;
    for (auto &folder : folders) {
      if (open_existing(guard, folder.path, FILE_READ_ATTRIBUTES, true)) {
        places.push_back(std::move(folder));
      }
    }

    auto drives = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
      wchar_t letter = L'A' + i;
      if (!(drives & (1 << i))) {
        continue;
      }
      auto type = drive_type(letter);
      if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) {
        continue;
      }
      const wchar_t root[] {letter, L':', L'\\', 0};
      wchar_t volume_name[MAX_PATH + 1] {};
      if (!GetVolumeInformationW(root, volume_name, MAX_PATH + 1, nullptr, nullptr, nullptr, nullptr, 0)) {
        continue;
      }
      places.push_back({"drive", to_utf8(root), drive_label(letter, volume_name)});
    }

    return places;
  }

  result_t<api::listing_t> list(const user_token_t &token, const std::string &path, std::uint64_t offset, std::uint64_t limit) {
    struct found_t {
      std::wstring name;
      DWORD attributes;
      std::uint64_t size;
      std::int64_t modified;

      bool dir() const {
        return attributes & FILE_ATTRIBUTE_DIRECTORY;
      }
    };

    std::vector<found_t> found;
    guard_t guard;
    {
      impersonation_t user {token};
      if (!user) {
        return std::unexpected(error_e::access_denied);
      }
      auto folder = open_existing(guard, path, FILE_LIST_DIRECTORY | SYNCHRONIZE, true);
      if (!folder) {
        return std::unexpected(folder.error());
      }

      std::vector<std::max_align_t> buffer(65536 / sizeof(std::max_align_t));
      while (GetFileInformationByHandleEx(folder->handle.get(), FileFullDirectoryInfo, buffer.data(), 65536)) {
        auto at = reinterpret_cast<const std::byte *>(buffer.data());
        while (true) {
          auto entry = reinterpret_cast<const FILE_FULL_DIR_INFO *>(at);
          std::wstring name {entry->FileName, entry->FileNameLength / sizeof(wchar_t)};
          if (name != L"." && name != L".." && well_formed(name)) {
            found.push_back({std::move(name), entry->FileAttributes, (std::uint64_t) entry->EndOfFile.QuadPart, entry->LastWriteTime.QuadPart});
          }
          if (entry->NextEntryOffset == 0) {
            break;
          }
          at += entry->NextEntryOffset;
        }
      }
      auto code = GetLastError();
      // A drive without any entry answers "not found"
      if (code != ERROR_NO_MORE_FILES && code != ERROR_FILE_NOT_FOUND) {
        return std::unexpected(to_error(code));
      }
    }

    std::ranges::sort(found, [](const found_t &a, const found_t &b) {
      if (a.dir() != b.dir()) {
        return a.dir();
      }
      auto order = CompareStringOrdinal(a.name.data(), a.name.size(), b.name.data(), b.name.size(), TRUE);
      return order == CSTR_EQUAL ? a.name < b.name : order == CSTR_LESS_THAN;
    });

    api::listing_t listing;
    if (path.size() > 3) {
      listing.parent = path.substr(0, std::max<std::size_t>(path.rfind('\\'), 2));
      if (listing.parent->size() == 2) {
        *listing.parent += '\\';
      }
    }
    listing.total = found.size();
    auto begin = std::min<std::uint64_t>(offset, found.size());
    auto end = begin + std::min<std::uint64_t>(limit, found.size() - begin);
    for (auto i = begin; i < end; ++i) {
      auto &entry = found[i];
      auto ticks = entry.modified - UNIX_EPOCH_TICKS;
      listing.entries.push_back({
        to_utf8(entry.name),
        entry.dir(),
        entry.dir() ? 0 : entry.size,
        ticks / TICKS_PER_SECOND - (ticks % TICKS_PER_SECOND < 0),
        (entry.attributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0,
      });
    }
    return listing;
  }

  result_t<api::stat_t> stat(const user_token_t &token, const std::string &path) {
    guard_t guard;
    impersonation_t user {token};
    if (!user) {
      return std::unexpected(error_e::access_denied);
    }
    // Asks for the content too, so a file that can't be read is refused here already
    auto file = open_existing(guard, path, GENERIC_READ, false);
    if (!file) {
      return std::unexpected(file.error());
    }
    return api::stat_t {path.substr(path.rfind('\\') + 1), file->size(), file->tag()};
  }

  result_t<api::piece_t> read(const user_token_t &token, const std::string &path, const std::string &tag, std::uint64_t offset, std::uint64_t length) {
    guard_t guard;
    impersonation_t user {token};
    if (!user) {
      return std::unexpected(error_e::access_denied);
    }
    auto file = open_existing(guard, path, GENERIC_READ, false);
    if (!file) {
      return std::unexpected(file.error());
    }
    if (file->tag() != tag) {
      return std::unexpected(error_e::changed);
    }

    api::piece_t piece;
    piece.file_size = file->size();
    if (offset < piece.file_size) {
      piece.bytes.resize(std::min({length, piece.file_size - offset, api::MAX_CHUNK}));
    }
    for (std::size_t done = 0; done < piece.bytes.size();) {
      OVERLAPPED at {};
      at.Offset = (DWORD) (offset + done);
      at.OffsetHigh = (DWORD) ((offset + done) >> 32);
      DWORD count = 0;
      if (!ReadFile(file->handle.get(), piece.bytes.data() + done, piece.bytes.size() - done, &count, &at) && GetLastError() != ERROR_HANDLE_EOF) {
        return last_error();
      }
      if (count == 0) {
        return std::unexpected(error_e::changed);  // cut shorter meanwhile
      }
      done += count;
    }

    // Written to while reading: the bytes may be of either version
    if (!GetFileInformationByHandle(file->handle.get(), &file->info)) {
      return last_error();
    }
    if (file->tag() != tag) {
      return std::unexpected(error_e::changed);
    }
    return piece;
  }

  result_t<api::sink_ptr_t> open_upload(const user_token_t &token, const std::string &dir, const std::string &name, std::uint64_t size, const std::string &id) {
    // A finished file under the temporary form would later be taken for a leftover
    if (!api::valid_name(name) || api::temp_name(name)) {
      return std::unexpected(error_e::bad_path);
    }

    guard_t guard;
    std::unique_ptr<file_sink_t> sink;
    {
      impersonation_t user {token};
      if (!user) {
        return std::unexpected(error_e::access_denied);
      }
      auto folder = open_existing(guard, dir, FILE_READ_ATTRIBUTES, true);
      if (!folder) {
        return std::unexpected(folder.error());
      }
      if (guard.refuses_name(folder->handle.get(), from_utf8(name))) {
        return std::unexpected(error_e::access_denied);
      }
      // From here on by its real path, so a link in dir can't be pointed elsewhere in between
      auto real_dir = final_path(folder->handle.get());
      if (real_dir.empty()) {
        return std::unexpected(error_e::bad_path);
      }
      if (!real_dir.ends_with(L'\\')) {
        real_dir += L'\\';
      }

      ULARGE_INTEGER available;
      if (!GetDiskFreeSpaceExW(real_dir.c_str(), &available, nullptr, nullptr)) {
        return last_error();
      }
      if (size > available.QuadPart) {
        return std::unexpected(error_e::disk_full);
      }

      remove_stale_uploads(real_dir);

      auto temp = real_dir + from_utf8(std::format("{}{}{}", api::TEMP_PREFIX, id, api::TEMP_SUFFIX));
      handle_t file {CreateFileW(temp.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_HIDDEN, nullptr)};
      if (!file) {
        return last_error();
      }
      auto error = check_opened(file.get());
      sink = std::make_unique<file_sink_t>(token, std::move(file), dir, name);
      if (error) {
        return std::unexpected(*error);  // the sink removes the file
      }
    }
    return sink;
  }
}  // namespace platf::files
