#ifndef PROTO_RECONSTRUCTOR
#define PROTO_RECONSTRUCTOR

#include <vector>
#include <array>
#include <set>
#include <chrono>
#include <map>
#include <utility>

#include "crypto/crypto_types.h"
#include "protocol/landmark/keyholder.h"

extern "C" {
    #include "sss.h"
}

class Reconstructor{
private:
    reconstructor_proto_data_t params;
    uint64_t current_round = 0;

    std::map<std::pair<int,uint64_t>,std::vector<uint64_t>> unsorted_bins; // Indexed (parent j + grain (= actual j),parent i (!= child i!))
    std::map<std::pair<int,uint64_t>,std::set<cpp_share>> confirmed_sets; // Indexed (actual j, known child i)
    std::vector<std::vector<cpp_share>> registered;
    std::pair<uint64_t, uint64_t> lastObs;

    inline static std::vector<std::chrono::duration<double>> row_dec_timings;
    inline static std::vector<std::chrono::duration<double>> reconstruction_timings; 
public:
    bool init_data(KeyHolder* kh);

    bool decrypt_row(uint8_t* in, size_t in_len);
    
    bool sort_bin(uint64_t msgid, uint64_t j, uint64_t prev_i);

    std::pair<uint64_t, uint64_t> get_psi();

    void increment_round();

    void print_stats();
};

#endif