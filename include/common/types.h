
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace common {

using Bytes = std::vector<std::uint8_t>;

using UserId = std::string;
using NoteId = std::string;
using ShareId = std::string;

using Aes256Key = std::array<std::uint8_t, 32>;

using GcmNonce = std::array<std::uint8_t, 12>;

using GcmTag = std::array<std::uint8_t, 16>;

} // namespace common
