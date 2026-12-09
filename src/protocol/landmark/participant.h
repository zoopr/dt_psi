#ifndef PROTO_PARTICIPANT
#define PROTO_PARTICIPANT

#include <set>
#include <chrono>

#include "crypto/crypto_types.h"
#include "protocol/landmark/keyholder.h"
#include "protocol/landmark/reconstructor.h"

class Participant{
private:
    participant_proto_data_t params;
    uint64_t current_round = 0;
    uint64_t observed_coord = -1;
    std::set<uint64_t> explored;
    std::set<uint64_t> confirmed;
    inline static std::vector<std::chrono::duration<double>> row_enc_timings{};

public:
    bool init_data(KeyHolder* kh);
    void explore(std::pair<uint64_t, uint64_t> expected_area);
    void force_coord(uint64_t coord);
    bool send_round_shares(Reconstructor *r);
    void update_confirmed(std::set<uint64_t> last_PSI);
    void print_stats();
};

#endif