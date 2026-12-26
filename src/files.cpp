/**
 * @file src/files.cpp
 * @brief Definitions for the platform-neutral part of file transfer.
 */
// standard includes
#include <algorithm>
#include <array>
#include <atomic>
#include <format>
#include <stdexcept>

// lib includes
#include <openssl/rand.h>

// local includes
#include "files.h"

using namespace std::literals;

namespace files {
  namespace {
    constexpr std::size_t MAX_NAME_UNITS = 255;
    constexpr std::size_t MAX_PATH_UNITS = 32000;

    /// Strict UTF-8 decoding: no overlong forms, surrogates or values past U+10FFFF.
    std::optional<std::u32string> decode(std::string_view utf8) {
      std::u32string out;
      out.reserve(utf8.size());

      for (std::size_t i = 0; i < utf8.size();) {
        auto lead = (std::uint8_t) utf8[i++];
        if (lead < 0x80) {
          out.push_back(lead);
          continue;
        }

        int more;
        char32_t value;
        char32_t smallest;
        if ((lead & 0xE0) == 0xC0) {
          more = 1;
          value = lead & 0x1F;
          smallest = 0x80;
        } else if ((lead & 0xF0) == 0xE0) {
          more = 2;
          value = lead & 0x0F;
          smallest = 0x800;
        } else if ((lead & 0xF8) == 0xF0) {
          more = 3;
          value = lead & 0x07;
          smallest = 0x10000;
        } else {
          return std::nullopt;
        }

        for (; more > 0; --more) {
          if (i == utf8.size() || ((std::uint8_t) utf8[i] & 0xC0) != 0x80) {
            return std::nullopt;
          }
          value = (value << 6) | ((std::uint8_t) utf8[i++] & 0x3F);
        }

        if (value < smallest || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) {
          return std::nullopt;
        }
        out.push_back(value);
      }

      return out;
    }

    std::size_t utf16_units(std::u32string_view text) {
      std::size_t units = 0;
      for (auto c : text) {
        units += c > 0xFFFF ? 2 : 1;
      }
      return units;
    }

    /// Whether Windows treats this name as a device, with or without an extension.
    bool reserved(std::u32string_view name) {
      auto stem = name.substr(0, name.find(U'.'));
      while (!stem.empty() && stem.back() == U' ') {
        stem.remove_suffix(1);
      }

      std::u32string upper {stem};
      for (auto &c : upper) {
        if (c >= U'a' && c <= U'z') {
          c -= U'a' - U'A';
        }
      }

      constexpr std::array devices {U"CON"sv, U"PRN"sv, U"AUX"sv, U"NUL"sv, U"CONIN$"sv, U"CONOUT$"sv};
      if (std::ranges::find(devices, std::u32string_view {upper}) != devices.end()) {
        return true;
      }

      // COM1 to COM9 and LPT1 to LPT9, also with superscript digits
      return upper.size() == 4 && (upper.starts_with(U"COM") || upper.starts_with(U"LPT")) &&
             U"0123456789\u00B9\u00B2\u00B3"sv.contains(upper[3]);
    }

    bool valid_component(std::u32string_view name) {
      if (name.empty() || utf16_units(name) > MAX_NAME_UNITS) {
        return false;
      }
      for (auto c : name) {
        if (c < 0x20 || c == 0x7F || U"<>:\"/\\|?*"sv.contains(c)) {
          return false;
        }
      }
      // Also covers "." and ".."
      if (name.back() == U'.' || name.back() == U' ') {
        return false;
      }
      return !reserved(name);
    }

    std::string new_id() {
      std::array<std::uint8_t, 16> bytes;
      if (RAND_bytes(bytes.data(), bytes.size()) != 1) {
        throw std::runtime_error("no random bytes");
      }
      std::string id;
      for (auto byte : bytes) {
        id += std::format("{:02x}", byte);
      }
      return id;
    }
  }  // namespace

  std::string_view kind(error_e error) {
    switch (error) {
      using enum error_e;
      case disabled:
        return "disabled"sv;
      case no_permission:
        return "no_permission"sv;
      case not_streaming:
        return "not_streaming"sv;
      case no_user:
        return "no_user"sv;
      case not_found:
        return "not_found"sv;
      case access_denied:
        return "access_denied"sv;
      case bad_path:
        return "bad_path"sv;
      case bad_request:
        return "bad_request"sv;
      case bad_offset:
        return "bad_offset"sv;
      case changed:
        return "changed"sv;
      case in_use:
        return "in_use"sv;
      case disk_full:
        return "disk_full"sv;
      case too_large:
        return "too_large"sv;
      case too_many:
        return "too_many"sv;
      case failed:
        break;
    }
    return "failed"sv;
  }

  int status(error_e error) {
    switch (error) {
      using enum error_e;
      case disabled:
      case no_permission:
      case not_streaming:
      case access_denied:
        return 403;
      case not_found:
        return 404;
      case bad_path:
      case bad_request:
        return 400;
      case no_user:
      case bad_offset:
      case changed:
      case in_use:
        return 409;
      case disk_full:
        return 507;
      case too_large:
        return 413;
      case too_many:
        return 429;
      case failed:
        break;
    }
    return 500;
  }

  std::optional<error_e> check(action_e action, bool enabled, crypto::PERM perm, bool streaming) {
    using crypto::PERM;

    auto has = [perm](PERM wanted) {
      return !!(perm & wanted);
    };

    bool permitted = false;
    switch (action) {
      case action_e::cancel:
        return std::nullopt;
      case action_e::places:
      case action_e::list:
        permitted = has(PERM::file_upload) || has(PERM::file_dwnload);
        break;
      case action_e::stat:
      case action_e::read:
        permitted = has(PERM::file_dwnload);
        break;
      case action_e::upload:
        permitted = has(PERM::file_upload);
        break;
    }

    if (!enabled) {
      return error_e::disabled;
    }
    if (!permitted || !has(PERM::_allow_view)) {
      return error_e::no_permission;
    }
    if (!streaming) {
      return error_e::not_streaming;
    }
    return std::nullopt;
  }

  bool valid_path(std::string_view utf8) {
    auto decoded = decode(utf8);
    if (!decoded) {
      return false;
    }

    std::u32string_view path {*decoded};
    if (path.size() < 3 || utf16_units(path) > MAX_PATH_UNITS) {
      return false;
    }
    auto letter = path[0] | 0x20;
    if (path[0] > 0x7F || letter < U'a' || letter > U'z' || path[1] != U':' || path[2] != U'\\') {
      return false;
    }

    path.remove_prefix(3);
    if (path.empty()) {
      return true;  // drive root
    }
    while (true) {
      auto end = path.find(U'\\');
      if (!valid_component(path.substr(0, end))) {
        return false;
      }
      if (end == path.npos) {
        return true;
      }
      path.remove_prefix(end + 1);
    }
  }

  bool valid_name(std::string_view utf8) {
    auto decoded = decode(utf8);
    return decoded && valid_component(*decoded);
  }

  bool temp_name(std::string_view name) {
    return name.size() == TEMP_PREFIX.size() + 32 + TEMP_SUFFIX.size() && name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX) &&
           name.substr(TEMP_PREFIX.size(), 32).find_first_not_of("0123456789abcdef") == name.npos;
  }

  std::string numbered_name(std::string_view name, int n) {
    if (n == 0) {
      return std::string {name};
    }

    auto dot = name.rfind('.');
    // ".env" has no extension, and a very long "extension" isn't one
    if (dot == name.npos || dot == 0 || name.size() - dot > 64) {
      dot = name.size();
    }
    auto stem = name.substr(0, dot);
    auto tail = std::format(" ({}){}", n, name.substr(dot));

    auto units = [](std::string_view text) {
      auto decoded = decode(text);
      return decoded ? utf16_units(*decoded) : text.size();
    };
    auto tail_units = units(tail);
    while (stem.size() > 1 && units(stem) + tail_units > MAX_NAME_UNITS) {
      // Drop one whole character
      while (stem.size() > 1 && ((std::uint8_t) stem.back() & 0xC0) == 0x80) {
        stem.remove_suffix(1);
      }
      stem.remove_suffix(1);
    }

    return std::string {stem} + tail;
  }

  std::string make_tag(std::uint64_t size, std::int64_t mtime) {
    return std::format("{:x}-{:x}", size, (std::uint64_t) mtime);
  }

  struct upload_registry_t::upload_t {
    enum class state_e {
      opening,
      open,
      finished,
      gone,
    };

    // Set once, before the upload is shared
    std::string id;
    std::string client;
    upload_request_t request;

    /// Written with the mutex held; atomic so open uploads can be counted without it.
    std::atomic<state_e> state = state_e::opening;
    std::atomic<bool> cancelled = false;  ///< Set without the mutex

    std::mutex mutex;  ///< Guards everything below
    sink_ptr_t sink;
    std::uint64_t received = 0;
    std::chrono::steady_clock::time_point last_used;  ///< Opened, last bytes received or finished
    finished_t result;
  };

  upload_registry_t::upload_registry_t(clock_t clock):
      clock(std::move(clock)) {
  }

  upload_registry_t::~upload_registry_t() {
    discard_all();
  }

  upload_registry_t::upload_ptr_t upload_registry_t::find(const std::string &client, const std::string &id) {
    std::lock_guard lock(mutex);
    auto it = uploads.find(id);
    if (it == uploads.end() || it->second->client != client) {
      return nullptr;
    }
    return it->second;
  }

  void upload_registry_t::forget(const std::string &id) {
    std::lock_guard lock(mutex);
    uploads.erase(id);
  }

  void upload_registry_t::end(upload_t &upload, end_e why) {
    if (upload.sink) {
      upload.sink->discard(why);
      upload.sink.reset();
    }
    upload.state = upload_t::state_e::gone;
    forget(upload.id);
  }

  result_t<std::string> upload_registry_t::start(const std::string &client, const upload_request_t &request, const factory_t &factory) {
    using state_e = upload_t::state_e;

    while (true) {
      auto upload = std::make_shared<upload_t>();
      upload->id = new_id();
      upload->client = client;
      upload->request = request;
      std::unique_lock upload_lock(upload->mutex);

      upload_ptr_t existing;
      {
        std::lock_guard lock(mutex);
        // Cancelled ones still have a file until they are disposed of
        std::size_t open = std::ranges::count(cancelled, client, &upload_t::client);
        for (auto &[_, other] : uploads) {
          if (other->client != client) {
            continue;
          }
          if (other->request.key == request.key) {
            existing = other;
            break;
          }
          auto state = other->state.load();
          if (state == state_e::opening || state == state_e::open) {
            ++open;
          }
        }
        if (!existing) {
          if (open >= MAX_UPLOADS) {
            return std::unexpected(error_e::too_many);
          }
          uploads.emplace(upload->id, upload);
        }
      }

      if (existing) {
        // Waits while the first request is still opening it
        std::lock_guard existing_lock(existing->mutex);
        if (existing->state == state_e::gone || existing->cancelled) {
          continue;
        }
        if (existing->request.owner != request.owner) {
          end(*existing, end_e::user_changed);
          continue;
        }
        if (existing->request.dir != request.dir || existing->request.name != request.name || existing->request.size != request.size) {
          return std::unexpected(error_e::bad_request);
        }
        return existing->id;
      }

      result_t<sink_ptr_t> sink = std::unexpected(error_e::failed);
      try {
        sink = factory(upload->id);
      } catch (const std::exception &) {
      }
      if (!sink) {
        end(*upload, end_e::failed);
        return std::unexpected(sink.error());
      }

      upload->sink = std::move(*sink);
      upload->last_used = clock();
      upload->state = state_e::open;
      return upload->id;
    }
  }

  std::expected<std::uint64_t, chunk_error_t> upload_registry_t::chunk(const std::string &client, const std::string &id, const std::string &owner, std::uint64_t offset, std::string_view bytes) {
    using state_e = upload_t::state_e;

    if (bytes.size() > MAX_CHUNK) {
      return std::unexpected(chunk_error_t {error_e::too_large, 0});
    }
    auto upload = find(client, id);
    if (!upload) {
      return std::unexpected(chunk_error_t {error_e::not_found, 0});
    }

    std::lock_guard lock(upload->mutex);
    if (upload->state == state_e::gone || upload->cancelled) {
      return std::unexpected(chunk_error_t {error_e::not_found, 0});
    }
    if (upload->request.owner != owner) {
      end(*upload, end_e::user_changed);
      return std::unexpected(chunk_error_t {error_e::no_user, 0});
    }
    if (offset != upload->received) {
      return std::unexpected(chunk_error_t {error_e::bad_offset, upload->received});
    }
    if (bytes.size() > upload->request.size - upload->received) {
      return std::unexpected(chunk_error_t {error_e::bad_request, 0});
    }
    if (upload->state == state_e::finished) {
      return upload->received;  // only an empty chunk gets here
    }

    if (!bytes.empty()) {
      if (auto error = upload->sink->write(offset, bytes)) {
        end(*upload, end_e::failed);
        return std::unexpected(chunk_error_t {*error, 0});
      }
      upload->received += bytes.size();
      upload->last_used = clock();
    }
    return upload->received;
  }

  result_t<finished_t> upload_registry_t::finish(const std::string &client, const std::string &id, const std::string &owner) {
    using state_e = upload_t::state_e;

    auto upload = find(client, id);
    if (!upload) {
      return std::unexpected(error_e::not_found);
    }

    std::lock_guard lock(upload->mutex);
    if (upload->state == state_e::gone || upload->cancelled) {
      return std::unexpected(error_e::not_found);
    }
    if (upload->request.owner != owner) {
      end(*upload, end_e::user_changed);
      return std::unexpected(error_e::no_user);
    }
    if (upload->state == state_e::finished) {
      return upload->result;
    }
    if (upload->received != upload->request.size) {
      return std::unexpected(error_e::bad_request);
    }

    auto result = upload->sink->finish();
    if (!result) {
      return result;  // still open: the client can try again or cancel
    }
    upload->result = *result;
    upload->sink.reset();
    upload->last_used = clock();
    upload->state = state_e::finished;
    return result;
  }

  void upload_registry_t::cancel(const std::string &client, const std::string &id) {
    std::lock_guard lock(mutex);
    auto it = uploads.find(id);
    if (it == uploads.end() || it->second->client != client || it->second->state != upload_t::state_e::open) {
      return;
    }
    it->second->cancelled = true;
    cancelled.push_back(std::move(it->second));
    uploads.erase(it);
  }

  bool upload_registry_t::dispose_cancelled() {
    std::vector<upload_ptr_t> all;
    {
      std::lock_guard lock(mutex);
      all.swap(cancelled);
    }
    std::erase_if(all, [this](const upload_ptr_t &upload) {
      std::unique_lock lock(upload->mutex, std::try_to_lock);
      if (!lock) {
        return false;
      }
      if (upload->state == upload_t::state_e::open) {
        end(*upload, end_e::cancelled);
      }
      return true;
    });

    std::lock_guard lock(mutex);
    cancelled.insert(cancelled.end(), all.begin(), all.end());
    return cancelled.empty();
  }

  void upload_registry_t::expire() {
    using state_e = upload_t::state_e;

    std::vector<upload_ptr_t> all;
    {
      std::lock_guard lock(mutex);
      for (auto &[_, upload] : uploads) {
        all.push_back(upload);
      }
    }

    auto now = clock();
    for (auto &upload : all) {
      std::unique_lock lock(upload->mutex, std::try_to_lock);
      if (!lock) {
        continue;  // in use right now
      }
      auto unused = now - upload->last_used;
      if (upload->state == state_e::open && unused >= UPLOAD_IDLE_LIMIT) {
        end(*upload, end_e::expired);
      } else if (upload->state == state_e::finished && unused >= FINISHED_MEMORY) {
        forget(upload->id);
      }
    }
  }

  bool upload_registry_t::discard_unused() {
    auto none_cancelled = dispose_cancelled();

    std::vector<upload_ptr_t> all;
    {
      std::lock_guard lock(mutex);
      for (auto &[_, upload] : uploads) {
        all.push_back(upload);
      }
    }
    bool none_left = none_cancelled;
    for (auto &upload : all) {
      std::unique_lock lock(upload->mutex, std::try_to_lock);
      if (!lock) {
        none_left = false;
      } else if (upload->state == upload_t::state_e::open) {
        end(*upload, end_e::stopped);
      }
    }
    return none_left;
  }

  void upload_registry_t::discard_all() {
    std::vector<upload_ptr_t> all;
    {
      std::lock_guard lock(mutex);
      all.swap(cancelled);
      for (auto &[_, upload] : uploads) {
        all.push_back(upload);
      }
      uploads.clear();
    }
    for (auto &upload : all) {
      std::lock_guard lock(upload->mutex);
      if (upload->state == upload_t::state_e::open) {
        end(*upload, upload->cancelled ? end_e::cancelled : end_e::stopped);
      }
    }
  }
}  // namespace files
