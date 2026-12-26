/**
 * @file src/platform/windows/files.h
 * @brief File access for file transfer, always as the normal (never elevated) signed-in user.
 */
#pragma once

// standard includes
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// platform includes
#include <Windows.h>

// local includes
#include "src/files.h"

namespace platf::files {
  namespace api = ::files;

  /// An access token, closed with its last copy. Empty means there is none.
  using user_token_t = std::shared_ptr<void>;

  /// The parts of a token that decide how much power it has.
  struct token_facts_t {
    bool elevated;  ///< TokenElevation
    TOKEN_ELEVATION_TYPE elevation_type;
    bool administrator;  ///< The Administrators group is enabled in it
    DWORD integrity;  ///< Integrity level RID
    bool service_account;  ///< SYSTEM, LocalService or NetworkService
  };

  api::result_t<token_facts_t> inspect_token(HANDLE token);

  /// Whether a token has more rights than a normal user's and must be reduced before use.
  bool must_reduce(const token_facts_t &facts);

  /**
   * @brief A token with the rights of a normal user.
   * @return A copy of the token if it already is one; a derived token (Administrators deny-only,
   *         no privileges, medium integrity) if it isn't; empty if that fails, and for service
   *         accounts. Never the stronger token.
   */
  user_token_t normal_user_token(HANDLE token);

  /**
   * @brief normal_user_token() of the user at the console.
   * @return no_user if nobody is signed in, access_denied if no normal-user token could be made.
   */
  api::result_t<user_token_t> console_user_token();

  /// Identifies the user of a token (their SID); empty on failure.
  std::string user_id(const user_token_t &token);

  /**
   * @brief Set what is refused with access_denied to everyone: this program's own configuration.
   * @details Compared by what was really opened, so links, short names and case make no difference.
   *          Call before any other function is in use.
   * @param folder Refused with everything in it.
   * @param files Refused wherever they are, also under another hard link, and as the name of an upload.
   */
  void protect(const std::filesystem::path &folder, const std::vector<std::filesystem::path> &files);

  /// protect() for the configuration folder and the files that this program is configured to use.
  void protect_own_files();

  /// How to ask where an open file is. Only tests change it, to imitate other kinds of drives.
  extern decltype(&GetFinalPathNameByHandleW) final_path_query;

  /**
   * @brief Refuse a path that leads away from the local drives, without opening what it leads to.
   * @details Follows links one step at a time, so no server is ever contacted.
   */
  std::optional<::files::error_e> check_before_open(const std::string &path);

  /**
   * @brief Refuse an open handle that isn't a file or folder on a local disk.
   * @details The last word on where a path led, whatever links were on the way.
   */
  std::optional<api::error_e> check_opened(HANDLE handle);

  /// The user's folders that exist, then the local drives that are ready.
  api::result_t<std::vector<api::place_t>> places(const user_token_t &token);

  /// One page of a folder: folders first, then files, each by name ignoring case.
  api::result_t<api::listing_t> list(const user_token_t &token, const std::string &path, std::uint64_t offset, std::uint64_t limit);

  api::result_t<api::stat_t> stat(const user_token_t &token, const std::string &path);

  /// Bytes of a file, fewer than length only at its end. `changed` if the tag is outdated.
  api::result_t<api::piece_t> read(const user_token_t &token, const std::string &path, const std::string &tag, std::uint64_t offset, std::uint64_t length);

  /// Create the hidden temporary file for an upload.
  api::result_t<api::sink_ptr_t> open_upload(const user_token_t &token, const std::string &dir, const std::string &name, std::uint64_t size, const std::string &id);
}  // namespace platf::files
