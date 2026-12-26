#pragma once
// Durable, owner-only file writes and an exclusive lock for the signer state.
#include <cstdio>
#include <filesystem>
#include <stdexcept>
#include <string>

#include "nos/util.hpp"

#if defined(_WIN32)
  #include <io.h>
  #include <windows.h>
#else
  #include <fcntl.h>
  #include <unistd.h>
#endif

namespace nos::tool {

namespace fs = std::filesystem;

// Fails closed: a lock left by a crash must be removed by the operator.
class FileLock {
public:
    explicit FileLock(const std::string& target) : path_(target + ".lock") {
        std::FILE* f = std::fopen(path_.c_str(), "wbx");
        if (!f) throw std::runtime_error("cannot lock " + path_ + " (another signer running, or stale lock)");
        std::fclose(f);
    }
    ~FileLock() { std::remove(path_.c_str()); }
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
private:
    std::string path_;
};

// temp file -> flush to disk -> atomic rename -> flush directory.
inline void write_secret_durable(const std::string& p, ByteView d) {
    const std::string tmp = p + ".tmp";
    std::remove(tmp.c_str());
#if defined(_WIN32)
    // Access rights are inherited from the directory ACL.
    std::FILE* f = std::fopen(tmp.c_str(), "wbx");
    if (!f) throw std::runtime_error("cannot create " + tmp);
    bool ok = std::fwrite(d.data(), 1, d.size(), f) == d.size() && std::fflush(f) == 0 && _commit(_fileno(f)) == 0;
    ok = std::fclose(f) == 0 && ok;
    ok = ok && MoveFileExW(fs::path(tmp).c_str(), fs::path(p).c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) throw std::runtime_error("cannot write " + p);
#else
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw std::runtime_error("cannot create " + tmp);
    std::size_t off = 0;
    while (off < d.size()) {
        const ssize_t n = ::write(fd, d.data() + off, d.size() - off);
        if (n <= 0) break;
        off += static_cast<std::size_t>(n);
    }
    bool ok = off == d.size() && ::fsync(fd) == 0;
    ok = ::close(fd) == 0 && ok;
    if (!ok || std::rename(tmp.c_str(), p.c_str()) != 0) throw std::runtime_error("cannot write " + p);
    const auto parent = fs::path(p).parent_path();
    const int dir = ::open(parent.empty() ? "." : parent.c_str(), O_RDONLY);
    if (dir < 0) throw std::runtime_error("cannot open directory of " + p);
    ok = ::fsync(dir) == 0;
    ::close(dir);
    if (!ok) throw std::runtime_error("cannot sync directory of " + p);
#endif
}

}  // namespace nos::tool
