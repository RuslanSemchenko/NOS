// nos: command-line front end for the NOS library.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

#include "nos/nos_all.hpp"

namespace fs = std::filesystem;
using namespace nos;

static Bytes read_file(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
static void write_file(const std::string& p, ByteView d) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    if (!f) throw std::runtime_error("cannot write " + p);
}
static void write_atomic(const std::string& p, ByteView d) {
    write_file(p + ".tmp", d);
    fs::rename(p + ".tmp", p);
}
static std::string password() {
    if (const char* e = std::getenv("NOS_PASSWORD")) return e;
    std::string s;
    std::fprintf(stderr, "password (input is visible; prefer NOS_PASSWORD): ");
    std::getline(std::cin, s);
    return s;
}
static int usage() {
    std::fputs(
        "nos hash [file]                      256-bit hash (stdin if no file)\n"
        "nos rand <bytes>                     random bytes as hex\n"
        "nos enc <in> <out>                   encrypt file with password (NOS_PASSWORD or prompt)\n"
        "nos dec <in> <out>                   decrypt file\n"
        "nos pwhash                           memory-hard password hash string\n"
        "nos pwverify <encoded>               verify password against string\n"
        "nos split <k> <n>                    secret hex on stdin -> n share lines\n"
        "nos combine                          share lines on stdin -> secret hex\n"
        "nos sig-keygen <state> <pub> [h]     new signer (2^h signatures, default 10)\n"
        "nos sig-sign <state> <msg> <sig>     sign (state file is updated first)\n"
        "nos sig-verify <pub> <msg> <sig>     verify\n", stderr);
    return 2;
}

int main(int argc, char** argv) try {
    if (argc < 2) return usage();
    const std::string c = argv[1];
    if (c == "hash") {
        Bytes data;
        if (argc > 2) data = read_file(argv[2]);
        else data.assign(std::istreambuf_iterator<char>(std::cin), {});
        std::puts(to_hex(hash(data)).c_str());
    } else if (c == "rand" && argc == 3) {
        Bytes b(std::stoul(argv[2])); random_bytes(b);
        std::puts(to_hex(b).c_str());
    } else if ((c == "enc" || c == "dec") && argc == 4) {
        const std::string out = std::string(argv[3]) + ".tmp";
        bool ok = true;
        {
            std::ifstream in(argv[2], std::ios::binary);
            std::ofstream o(out, std::ios::binary | std::ios::trunc);
            if (!in || !o) throw std::runtime_error("cannot open files");
            if (c == "enc") encrypt_stream(in, o, password());
            else ok = decrypt_stream(in, o, password());
        }
        if (!ok) { fs::remove(out); std::fputs("decryption failed (wrong password or corrupted file)\n", stderr); return 1; }
        fs::rename(out, argv[3]);
    } else if (c == "pwhash") {
        std::puts(pwhash_encode(password()).c_str());
    } else if (c == "pwverify" && argc == 3) {
        const bool ok = pwhash_verify(password(), argv[2]);
        std::puts(ok ? "OK" : "MISMATCH");
        return ok ? 0 : 1;
    } else if (c == "split" && argc == 4) {
        std::string line; std::getline(std::cin, line);
        auto secret = from_hex(line);
        if (!secret) { std::fputs("secret must be hex\n", stderr); return 1; }
        Drbg rng;
        for (const auto& s : shamir_split(*secret, std::stoul(argv[2]), std::stoul(argv[3]), rng)) {
            Bytes enc{s.x}; enc.insert(enc.end(), s.y.begin(), s.y.end());
            std::puts(to_hex(enc).c_str());
        }
    } else if (c == "combine") {
        std::vector<Share> shares; std::string line;
        while (std::getline(std::cin, line)) {
            auto b = from_hex(line);
            if (!b || b->size() < 2) continue;
            shares.push_back({(*b)[0], Bytes(b->begin() + 1, b->end())});
        }
        auto s = shamir_combine(shares);
        if (!s) { std::fputs("cannot reconstruct (not enough or corrupted shares)\n", stderr); return 1; }
        std::puts(to_hex(*s).c_str());
    } else if (c == "sig-keygen" && argc >= 4) {
        auto s = sig::Signer::generate(argc > 4 ? std::stoul(argv[4]) : 10);
        write_atomic(argv[2], s.export_state());
        write_file(argv[3], s.public_key());
    } else if (c == "sig-sign" && argc == 5) {
        auto s = sig::Signer::import_state(read_file(argv[2]));
        if (!s) { std::fputs("bad state file\n", stderr); return 1; }
        const Bytes sg = s->sign(read_file(argv[3]));
        write_atomic(argv[2], s->export_state());      // persist new index BEFORE releasing signature
        write_file(argv[4], sg);
        std::fprintf(stderr, "%llu signatures left\n", static_cast<unsigned long long>(s->remaining()));
    } else if (c == "sig-verify" && argc == 5) {
        const bool ok = sig::verify(read_file(argv[2]), read_file(argv[3]), read_file(argv[4]));
        std::puts(ok ? "VALID" : "INVALID");
        return ok ? 0 : 1;
    } else return usage();
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "error: %s\n", e.what());
    return 1;
}
