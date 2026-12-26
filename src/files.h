/**
 * @file src/files.h
 * @brief File transfer for paired clients: path rules, access checks and upload bookkeeping.
 * @details Platform-neutral. Nothing here touches the disk; see platform/windows/files.h for
 *          that and files_http.h for the HTTP side.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// local includes
#include "crypto.h"

namespace files {
  constexpr std::uint64_t MAX_CHUNK = 8388608;  ///< Most bytes in one read or upload chunk
  constexpr std::uint64_t MAX_LIST = 500;  ///< Most entries in one list answer
  constexpr std::size_t MAX_UPLOADS = 16;  ///< Open uploads per client
  constexpr auto UPLOAD_IDLE_LIMIT = std::chrono::minutes(10);  ///< An upload without a chunk for this long is discarded
  constexpr auto FINISHED_MEMORY = std::chrono::minutes(10);  ///< How long the answer of a finished upload is remembered
  constexpr auto STALE_TEMP_AGE = std::chrono::hours(24);  ///< Age at which a crash leftover is removed

  constexpr std::string_view TEMP_PREFIX = "~opossum-";
  constexpr std::string_view TEMP_SUFFIX = ".part";

  enum class error_e {
    disabled,  ///< Turned off in the configuration
    no_permission,  ///< This client lacks the permission
    not_streaming,  ///< No live stream from this client
    no_user,  ///< Nobody is logged in
    not_found,  ///< No such file, folder or upload id
    access_denied,  ///< The operating system refuses this user
    bad_path,  ///< Path or name not allowed
    bad_request,  ///< Malformed body or numbers
    bad_offset,  ///< Not the next byte of the upload
    changed,  ///< File changed since stat
    in_use,  ///< Locked by another program
    disk_full,  ///< No room
    too_large,  ///< Chunk over MAX_CHUNK
    too_many,  ///< Too many open uploads
    failed,  ///< Anything else
  };

  template<class T>
  using result_t = std::expected<T, error_e>;

  /// The error's name in the API.
  std::string_view kind(error_e error);

  /// The error's HTTP status.
  int status(error_e error);

  enum class action_e {
    places,
    list,
    stat,
    read,
    upload,
    cancel,
  };

  /**
   * @brief Whether a paired client may do this now.
   * @return The first check that fails (setting, permission, live stream), or std::nullopt.
   */
  std::optional<error_e> check(action_e action, bool enabled, crypto::PERM perm, bool streaming);

  /// Whether this is an absolute drive-letter path without any special form.
  bool valid_path(std::string_view utf8);

  /// Whether this is a single, ordinary file name.
  bool valid_name(std::string_view utf8);

  /// Whether this is the name of an unfinished upload's temporary file.
  bool temp_name(std::string_view name);

  /// `name (n).ext`; the name itself when n is 0. Shortened if needed to stay a valid name.
  std::string numbered_name(std::string_view name, int n);

  /// Opaque value that changes when the file's size or modified time does.
  std::string make_tag(std::uint64_t size, std::int64_t mtime);

  struct place_t {
    std::string kind;
    std::string path;
    std::string label;
  };

  struct entry_t {
    std::string name;
    bool dir;
    std::uint64_t size;
    std::int64_t modified;  ///< Unix seconds
    bool hidden;
  };

  struct listing_t {
    std::optional<std::string> parent;
    std::uint64_t total;
    std::vector<entry_t> entries;
  };

  struct stat_t {
    std::string name;
    std::uint64_t size;
    std::string tag;
  };

  struct piece_t {
    std::string bytes;
    std::uint64_t file_size;
  };

  struct finished_t {
    std::string name;
    std::string path;
  };

  /// Why an upload ended without being finished.
  enum class end_e {
    cancelled,
    failed,
    expired,
    stopped,
    user_changed,  ///< Another user signed in to the computer
  };

  /// Where the bytes of one upload go.
  class sink_t {
  public:
    virtual ~sink_t() = default;
    virtual std::optional<error_e> write(std::uint64_t offset, std::string_view bytes) = 0;
    /// Give the file its final name. After an error it may be called again.
    virtual result_t<finished_t> finish() = 0;
    /// Remove everything written.
    virtual void discard(end_e why) = 0;
  };

  using sink_ptr_t = std::unique_ptr<sink_t>;

  struct upload_request_t {
    std::string key;  ///< Chosen by the client; repeating it finds the same upload
    std::string dir;
    std::string name;
    std::uint64_t size;
    std::string owner;  ///< The user whose files these are
  };

  struct chunk_error_t {
    error_e error;
    std::uint64_t received;  ///< Only meaningful for bad_offset
  };

  /**
   * @brief The open and recently finished uploads of all clients.
   * @details Thread-safe. Each upload has its own lock, so a slow one doesn't hold up the others.
   */
  class upload_registry_t {
  public:
    using clock_t = std::function<std::chrono::steady_clock::time_point()>;
    using factory_t = std::function<result_t<sink_ptr_t>(const std::string &id)>;

    explicit upload_registry_t(clock_t clock = std::chrono::steady_clock::now);
    ~upload_registry_t();

    /**
     * @brief Open an upload, or find the one this client already opened with this key.
     * @param factory Creates the sink; called at most once, and not for a repeated key.
     * @return bad_request if the key was used for another file.
     */
    result_t<std::string> start(const std::string &client, const upload_request_t &request, const factory_t &factory);

    /**
     * @param owner The user signed in now. If that isn't who started the upload, it is discarded.
     * @return The bytes received so far.
     */
    std::expected<std::uint64_t, chunk_error_t> chunk(const std::string &client, const std::string &id, const std::string &owner, std::uint64_t offset, std::string_view bytes);

    /// @param owner As for chunk().
    result_t<finished_t> finish(const std::string &client, const std::string &id, const std::string &owner);

    /**
     * @brief Give up an open upload. Does nothing for an unknown, finished or foreign id.
     * @details Never waits, not even for a write to this upload that is stuck. The id is unknown from
     *          now on; the file is removed by the next dispose_cancelled().
     */
    void cancel(const std::string &client, const std::string &id);

    /// Discard cancelled uploads that aren't in use. @return Whether none are left.
    bool dispose_cancelled();

    /// Discard idle uploads and forget old finished ones.
    void expire();

    /// Discard every upload that isn't in use. @return Whether none are left.
    bool discard_unused();

    /// Discard every upload, waiting for those in use.
    void discard_all();

  private:
    struct upload_t;
    using upload_ptr_t = std::shared_ptr<upload_t>;

    upload_ptr_t find(const std::string &client, const std::string &id);
    void forget(const std::string &id);
    void end(upload_t &upload, end_e why);

    clock_t clock;
    // Lock order: an upload's own mutex may be held when taking this one, never the reverse.
    std::mutex mutex;
    std::unordered_map<std::string, upload_ptr_t> uploads;
    std::vector<upload_ptr_t> cancelled;  ///< No longer in uploads, but not discarded yet
  };
}  // namespace files
