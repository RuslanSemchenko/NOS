// Code must reproduce the frozen vectors in tests/kat.txt byte for byte.
#include <algorithm>
#include <fstream>
#include <sstream>

#include "../tools/kat_gen.hpp"

int main() {
    std::ifstream f(NOS_KAT_FILE, std::ios::binary);
    if (!f) { std::printf("FAIL: cannot open %s\n", NOS_KAT_FILE); return 1; }
    std::stringstream ss;
    ss << f.rdbuf();
    std::string want = ss.str(), got = nos::kat::generate();
    want.erase(std::remove(want.begin(), want.end(), '\r'), want.end());
    if (want != got) {
        std::printf("FAIL: vectors differ\n--- got\n%s", got.c_str());
        return 1;
    }
    std::printf("test_kat: all passed\n");
    return 0;
}
