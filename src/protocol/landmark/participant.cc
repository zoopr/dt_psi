#include <algorithm>
#include <iterator>
#include <vector>
#include <cstring>
#include <iostream>
#include <numeric>
#include <cstdlib>
#include <string>
#include <bit>


#include "crypto/crypto_primitives.h"
#include "participant.h"

bool Participant::init_data(KeyHolder *kh)
{
    return kh->serve_participant(&params);
}

void Participant::explore(std::pair<uint64_t, uint64_t> expected_area)
{
    uint64_t known_i = expected_area.second;
    uint64_t known_j = expected_area.first;
    uint64_t rand_range = std::bit_width(params.coord_range) - known_j;
    uint64_t rand_mask = (1 << rand_range) - 1;

    // Generate random coordinate at highest resolution, in parent sub-section of known observations
    uint64_t real_coord = (known_i << rand_range) + CryptoPrimitives::secure_random_uint64(rand_mask);
    // std::cout <<"Looking at coord " <<real_coord << std::endl;
    
    // Sensing (with slight noise to test parent groups)
    // Hardcoded common static landmark target. If exact match, or slight chance in neighbour, generate observation.
    uint64_t landmark_coord = 15;
    // Small chance of producing a compatible observation from a parent.
    if (real_coord == landmark_coord || (!CryptoPrimitives::secure_random_uint64(100) && real_coord>>4 == landmark_coord>>4)) {
        observed_coord = real_coord; // Register latest observation. This will then be processed when we periodically call send_round_shares.
        // std::cout<< "Target potentially observed. Coordinate: " << real_coord << std::endl;
    } 
}

bool Participant::send_round_shares(Reconstructor *r)
{
    std::chrono::high_resolution_clock::time_point start,end;
    
    uint64_t jmax = std::bit_width(params.coord_range);

    std::vector<cpp_share> ei(jmax);
    if (observed_coord == -1) 
    {
        current_round += 1; // One message per round. Increment regardless
        return false; // No feasible observation produced yet, skip transmission
    }

    // std::cout << "Sending " << observed_coord << " to R..." <<std::endl;

    start = std::chrono::high_resolution_clock::now();


    for (uint64_t j = 0; j <= jmax; j+=2) { // Quadtree-based grain, hardcoded for now
            uint64_t j_coord = observed_coord >> (jmax - j - 1); // Crop to first j bits.
            ei[(int)j/2] = params.shareMatrix(j, current_round, j_coord);
            // std::cout << "- Selected share for " << j<<","<< current_round <<","<< j_coord <<":"<< std::hex;
            // for (const auto& i : ei[(int)j/2]) {
            //     std::cout << (int) i;
            // }
            // std::cout << std::dec << '\n';
    }

    // Past payload generation, the encryption code should remain almost identical. TODO verify if nonce/AAD is still correct.

    // KEM+AEAD encryption.
    uint8_t eph_pr[32],eph_pub[32],ss[32],roundkey[32];
    // Create ephemeral pair
    CryptoPrimitives::x25519_keypair(eph_pub,eph_pr);
    // Shared secret from eph private and Reconstructor pub
    CryptoPrimitives::x25519_shared(ss,eph_pr,params.reconstructor_pubkey);
    // Create symmetric round key with info = little-endian round value
    CryptoPrimitives::hkdf_sha256(roundkey,32,ss,32,0,0,(const uint8_t *)&current_round,sizeof(current_round));
    // std::cout << "DEBUG roundkey par: " << roundkey << std::endl;


    std::vector<uint8_t> c_sym;
    std::array<uint8_t, 12> produced_nonce; // Generated inside encryption, not here!
    // Not great cast to ei[0][0] for start pointer. they SHOULD be continuously allocated.
    CryptoPrimitives::aes_gcm_encrypt(&c_sym, 0,ei.data()->data(),ei.size()*sizeof(ei[0]),(const uint8_t *)&current_round,sizeof(current_round),roundkey,produced_nonce.data());
    
    // Generate final ciphertext to MAC
    // std::cout << "Generate final ciphertext to MAC" << std::endl;
    std::vector<uint8_t> C_i(sizeof(eph_pub)+12+(c_sym.size())+sizeof(current_round)); // C_sym has size()*uint8_t=1 size
    // TERRIBLE pointer math to allocate continuously.
    uint8_t* ci_ptr = C_i.data();
    std::memcpy(ci_ptr,eph_pub,sizeof(eph_pub));
    ci_ptr += sizeof(eph_pub);
    std::memcpy(ci_ptr,produced_nonce.data(),12);
    ci_ptr += 12;
    std::memcpy(ci_ptr,c_sym.data(),c_sym.size());
    ci_ptr += c_sym.size();
    std::memcpy(ci_ptr,&current_round,sizeof(current_round));

    // Derive round-MAC key. NOTE: reuse roundkey buffer for simplicity. Be careful.
    
    // std::cout << "Derive MAC key" << std::endl;
    CryptoPrimitives::hkdf_sha256(roundkey,32,params.kG,32,0,0,(const uint8_t *)&current_round,sizeof(current_round));
    std::array<uint8_t, 64> hmac_tag; // Could be 32, but we are forcing compatibility with Sha512 if we want to use it.
    size_t tag_len = 64;
    CryptoPrimitives::aes_hmac_tag(hmac_tag.data(),&tag_len,roundkey,sizeof(roundkey),C_i.data(),sizeof(C_i));

    // Final structure to send: (C_i || tag, sizeof()) 
    
    std::vector<uint8_t> final_c(C_i.size()+tag_len);
    std::memcpy(final_c.data(),C_i.data(),C_i.size());
    if (tag_len != 32) {
        throw std::runtime_error("Tag_len != 32 but we should be in SHA256. Wrong params?");
    }
    std::memcpy(final_c.data()+C_i.size(),hmac_tag.data(),32);

    
    end = std::chrono::high_resolution_clock::now();
    row_enc_timings.push_back(std::chrono::duration_cast<std::chrono::duration<double>>(end-start));

    // DEBUG: Print packet sizes in participant processing
    // std::cout<<"\n  share bytes: "<<sizeof(cpp_share)<<"\n  share row "<<ei.size()<<"\n  encrypted ciphertext size:"<<c_sym.size()\
    // <<"\n  pre-MAC payload size:"<<C_i.size()<<"\n  final packet size:"<<final_c.size()<<std::endl;
    
    current_round += 1; // One message per round. Increment regardless

    if (!r->decrypt_row(final_c.data(), final_c.size())){
        std::cout << "Something went wrong in the decryption. Check self-synchronized params. Current round: "<< current_round-1 <<std::endl;
        return false;
    }
    
    return true;
}

void Participant::update_confirmed(std::set<uint64_t> last_PSI) // Same with this. Keep whatever collection of coordinates R sends us.
{
    if (last_PSI.size())
        confirmed = last_PSI;
}

void Participant::force_coord(uint64_t coord) // For testing, force a known coordinate to be observed. This will be used in the next send_round_shares call.
{
    observed_coord = coord;
}

void Participant::print_stats()
{
    if (std::getenv("PLOT_HELPER")){
        if (!std::strncmp(std::getenv("PLOT_HELPER"),"2",1)) {
            auto pre = "("+std::to_string(params.coord_range)+",";
            CryptoPrimitives::print_stats(row_enc_timings, pre);
        } // Otherwise no-print (we're doing another graph.)
    } else {
        CryptoPrimitives::print_stats(row_enc_timings, "Row encryption");
    }

    row_enc_timings.clear();
}
