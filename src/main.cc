
#include <cstdlib>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>



#include <sss.h>


#include <crypto/crypto_primitives.h>
#include <protocol/landmark/keyholder.h>
#include <protocol/landmark/participant.h>
#include <protocol/landmark/reconstructor.h>


// // Toy example macros, leave when done
// #define NUM_SHARES 5
// #define THRESHOLD 3
#define MIN_THRESHOLD 2
#define MIN_COORDS 1<<10
#define MIN_PARTICIPANTS 15

#define MAX_THRESHOLD 7
#define MAX_COORDS 1<<10
#define MAX_PARTICIPANTS 255

int shortcut = 0; // possible values: 0=full test, 1=init-only, 2=enc-dec only, 3=full test but no stat prints. 

void base_experiment(uint8_t num_participants, uint64_t coords_size, uint8_t max_rounds, uint8_t threshold){
    /*
    PHASE 1: Initialization
    */

    KeyHolder kh(coords_size,num_participants,max_rounds,threshold);

    if (shortcut == 0 || shortcut == 1) { // Reinitialize kh 100 times to produce param generation stats.
        for (int i = 0; i<99; i++)
            KeyHolder kh(coords_size,num_participants,max_rounds,threshold);
        kh.print_stats();
    }
    if (shortcut == 1) return; // Short circuit to only test init

    std::vector<Participant> partList;
    for (int i = 0; i < num_participants; ++i) {
        Participant p;
        p.init_data(&kh);
        partList.push_back(p);
    }

    Reconstructor r;
    r.init_data(&kh);


    /*
    PHASE 2: Exploration and reconstruction
    */

    std::pair<uint64_t,uint64_t> lastPsi = {0,0};

    for (int round = 0; round < max_rounds; ++round){
        // std::cout << "### ROUND " << round << std::endl;
        
        // True random test.
        // for (int i = 0; i < num_participants; ++i) {
        //     partList[i].explore(lastPsi);          
        // }

        // Benchmark: force largest combinatorial search by forcing t-1 participants to observe each bottom-level child of the same j-2 parent. 
        // This will produce the largest number of combinations for the reconstructor to test.
        if (num_participants < 4*threshold-3) {
            std::cerr << "Not enough participants to test worst-case combinatorial search. Increase number of participants or decrease threshold." << std::endl;
            return; // Non-destructive error for batch testing. We don't want to crash the whole test suite.
        }
        for (int i = 0; i < 4*threshold-3; ++i) {
            partList[i].force_coord(i%4); // Create 3 groups of t-1 and 1 group of t, tested last.
        }

        for (int i = 0; i < num_participants; ++i) {
            partList[i].send_round_shares(&r);
            // This will produce the latest partial or full match, stored in lastObs.
            // However, lastObs is broadcast and reset after each message received, regardless of a potential increase in precision.
            // So we check for that here, and discard useless inaccurate observations.
            // The more complex cases, such as mobile targets, might require processing of potential trajectories and interpolations of lookups. 
            // We won't worry about that here.
            if (r.get_psi().first > lastPsi.first){
                lastPsi = r.get_psi();
            }
        }
        // If we only want to test row encryption and decryption (shortcut 2), print stats for both here, then short circuit.
        // no need to do this for full tests (shortcut 0)
        if (shortcut == 2) {
            partList[0].print_stats();
            r.print_stats(); 
            return;
        }
        r.increment_round();
    /*
    PHASE 3: HANDOVER
    Implicit in r.get_psi(). For now we're storing the last PSI externally and passing it to explore(), but in a real system this would be broadcast to all participants and the next round of exploration would be based on that.
    */

        if (shortcut == 0) {
            // Print full stats.        
            partList[0].print_stats();
            r.print_stats();
        }
    }
}

int main(int argc, char *argv[]){

    // Toy example: are our primitives imported properly

    // uint8_t priv[32];
    // uint8_t pub[32];


    // sss_Share ourShares[NUM_SHARES];
    // const char secret[sss_MLEN] = "wow this works";
    // char reconstruct[sss_MLEN];

    // // Curve 25519 tests

    // CryptoPrimitives::x25519_keypair(priv,pub);

    // std::cout << "Priv: " << std::endl;
    // for (const auto& e : priv) {
    //     std::cout << std::hex << +e;
    // }

    // std::cout << "\nPub: " << std::endl;
    // for (const auto& e : pub) {
    //     std::cout << std::hex << +e;
    // }

    // // SSS tests
    // // Construct N shares at threshold T
    // CryptoPrimitives::sss_share_gen(*ourShares, sizeof(ourShares), (uint8_t*) secret, (const uint8_t) NUM_SHARES, (const uint8_t) THRESHOLD); 
    // // Reconstruct from shares 3-5. Obviously the shares size is wrong now, but the primitive doesn't use it.
    // CryptoPrimitives::sss_share_reconstruct((uint8_t*) reconstruct, sizeof(reconstruct), ourShares[2], sizeof(ourShares), (const uint8_t) THRESHOLD);

    // std::cout << "\nSSS test....\nReconstructed:" << reconstruct << std::endl;
    try { 

    uint8_t max_rounds = 1; // Single-shot worst case testing. 


    // Set to default macros, but allow external values.
    int min_threshold=MIN_THRESHOLD,max_threshold=MAX_THRESHOLD;
    int min_coords=MIN_COORDS,max_coords=MAX_COORDS;
    int min_participants=MIN_PARTICIPANTS,max_participants=MAX_PARTICIPANTS;


    // Allow external parameter ranges if available
    if (argc > 1) {
        // explicitly handle argc != 8, as we expect exactly 7 params
        if (argc != 8){
            std::cout<<"Usage: "<<argv[0]<<" [min_t max_t min_coord max_coord min_part max_part shortcut]"<<std::endl;
            return -1;
        }
        // Other errors are handled by the try{}
        min_threshold = std::stoi(argv[1]);
        max_threshold = std::stoi(argv[2]);
        min_coords = std::stoi(argv[3]);
        max_coords = std::stoi(argv[4]);
        min_participants = std::stoi(argv[5]);
        max_participants = std::stoi(argv[6]);
        shortcut = std::stoi(argv[7]);
    }

    // Base experiment single runs to init a bunch of lazy timed stuff.
    base_experiment(15,64,1,2);
    base_experiment(15,64,1,2);

    for (uint8_t threshold = min_threshold; threshold <= max_threshold; threshold++) {
        std::cout <<"T="<< std::dec<<(int)threshold<< std::endl;
        for (uint64_t coords_size = min_coords; coords_size <= max_coords; coords_size *= 4){
            for (int num_participants = min_participants; num_participants <= max_participants; num_participants = (num_participants+1) *2 - 1) // We want to be able to test up to 255 but for condition gets funky around uint8 limit. Easier like this.
            {
                if (!std::getenv("PLOT_HELPER")){
                    std::cout<<"# Starting experiment N,L,Rmax,T:"<<num_participants<<","<<coords_size<<","<<(int)max_rounds<<","<<(int)threshold<<std::endl;
                }
                base_experiment((uint8_t)num_participants, coords_size, max_rounds, threshold);
            }
        }
    }        
        

    } catch (const std::exception& e) {
        std::cerr << "Main test failed: " << e.what() << std::endl;
        return -1;
    }

    return 0;
}
