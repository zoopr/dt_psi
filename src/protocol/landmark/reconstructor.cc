
#include <cstring>
#include <stdexcept>
#include <iostream>
#include <numeric>
#include <cstdlib>
#include <string>
#include <bit>

#include "crypto/crypto_primitives.h"
#include "reconstructor.h"

bool Reconstructor::init_data(KeyHolder *kh)
{
    return kh->serve_reconstructor(&params);
}

bool Reconstructor::decrypt_row(uint8_t *in, size_t in_len)
{
    std::chrono::high_resolution_clock::time_point start, end;
    // See paper protocol for precise implementation details.
    
    std::array<uint8_t, 32> reported_tag; 
    std::array<uint8_t, 64> hmac_tag; // Could be 32, but we are forcing compatibility with Sha512 if we want to use it.
    size_t tag_len = 32; // Hardcoded because of our use of sha256. TODO: move to KH-defined params as in the paper!
    
    size_t Ci_len = in_len-tag_len;
    std::vector<uint8_t> C_i(Ci_len);    
    
    std::array<uint8_t, 12> produced_nonce;

    uint8_t mac_key[32];
    uint8_t eph_pub[32],ss[32],roundkey[32];
    uint64_t current_round_received;

    // Only the (slightly) variable size ciphertext is left.
    size_t csym_size = Ci_len-(sizeof(eph_pub)+produced_nonce.size()+sizeof(current_round_received));
    size_t csym_off = sizeof(eph_pub)+produced_nonce.size();
    std::vector<uint8_t> C_sym(csym_size);

    size_t num_shares = std::bit_width(params.coord_range);

    std::vector<uint8_t> raw_ei(num_shares*sizeof(cpp_share));
    std::vector<cpp_share> ei(num_shares);



    start = std::chrono::high_resolution_clock::now();


    // Generate MAC key for tag retrieval.
    
    // std::cout << "Generate Reconstructor mac" << std::endl;
    CryptoPrimitives::hkdf_sha256(mac_key,32,params.kG,32,0,0,(const uint8_t *)&current_round,sizeof(current_round));
    
    // Dissect ciphertext.
    
    // std::cout << "Dissect ciphertext" << std::endl;

    // std::cout << "Expected ciphertext len: " <<Ci_len<< std::endl;
    std::memcpy(C_i.data(), in, Ci_len);
    std::memcpy(reported_tag.data(), in+Ci_len, tag_len);
    
    // Confirm HMAC
    
    // std::cout << "Confirm HMAC" << std::endl;
    tag_len = 64; // For compatibility with max allowed SHA512. We will use Sha256, and this is reflected in dissection above.
    CryptoPrimitives::aes_hmac_tag(hmac_tag.data(),&tag_len,mac_key,sizeof(mac_key),C_i.data(),sizeof(C_i));

    if (tag_len != 32){
        throw std::runtime_error("Incorrect HMAC tag length. Wrong params?");
    } else if (!CryptoPrimitives::secure_compare(reported_tag.data(),hmac_tag.data(),tag_len)){ // Non-critical error, but wrong params!
        std::cout << "Error: wrong HMAC tag! check parameters, likely round mismatch. Reconstructor thinks it's " << current_round <<std::endl;
        return false;
    }
    // Determine round key from given eph_pub + r_priv
    // KEM+AEAD encryption.
    // Ephemeral pubkey is at offset 0.
    std::memcpy(eph_pub, C_i.data(), 32);
    // Shared secret from eph private and Reconstructor pub
    CryptoPrimitives::x25519_shared(ss,params.reconstructor_privkey,eph_pub);
    // Create symmetric round key with info = little-endian round value
    CryptoPrimitives::hkdf_sha256(roundkey,32,ss,32,0,0,(const uint8_t *)&current_round,sizeof(current_round));
    // std::cout << "DEBUG roundkey rec: " << roundkey << std::endl;
    
    
    // Nonce is second.
    std::memcpy(produced_nonce.data(), C_i.data()+sizeof(eph_pub), 12);

    std::memcpy(&current_round_received, C_i.data()+C_i.size()-sizeof(current_round_received), sizeof(current_round_received));
    // Check if we are synchronized!
    if (current_round_received != current_round) {
        std::cout << "Discrepancy in round numbers: "<< current_round_received << "vs. local " << current_round << std::endl;
        throw std::runtime_error("Round number mismatch!");
    }

    // Third member in C_i bufer.
    std::memcpy(C_sym.data(), C_i.data()+csym_off, csym_size);
    
    // Decrypt C_i based on received nonce and round key
    if (!CryptoPrimitives::aes_gcm_decrypt(&raw_ei,raw_ei.size()*sizeof(raw_ei[0]),C_sym.data(),csym_size,(const uint8_t *)&current_round,sizeof(current_round),roundkey,produced_nonce.data())){
        std::cout << "Tag correct, but decryption unsuccessful! Skipping row..."<<std::endl;
        return false;
    }
    // Just for convenience, copy into proper vector of shares, then add to matrix.
    std::memcpy(ei.data()->data(),raw_ei.data(),raw_ei.size()*sizeof(raw_ei[0]));
    
    end = std::chrono::high_resolution_clock::now();
    row_dec_timings.push_back(std::chrono::duration_cast<std::chrono::duration<double>>(end-start));

    // std::cout << "Row decryption complete. Duration: " << std::chrono::duration_cast<std::chrono::duration<double>>(end-start).count() <<"s "<<std::endl;

    registered.push_back(ei);// Add to registered message vector. Message ID = len-1

    // std::cout << "Decryption and registration complete (" << registered.size() -1 << "). Processing..."<<std::endl;

    // Immediately process decrypted observation
    start = std::chrono::high_resolution_clock::now();
    lastObs = {0,0};
    if (sort_bin(registered.size()-1, 0, 0)){
        // std::cout << "Full match. Current observation state: " << lastObs.first <<","<< lastObs.second << std::endl;
    } else {
        // std::cout << "Partial match. Current observation state: " << lastObs.first <<","<< lastObs.second << std::endl;
    }
    end = std::chrono::high_resolution_clock::now();
    reconstruction_timings.push_back(std::chrono::duration_cast<std::chrono::duration<double>>(end-start));

    return true;
}


bool Reconstructor::sort_bin(uint64_t msgid, uint64_t j, uint64_t prev_i)
{
    uint8_t msgbuf[sss_MLEN] = {0,};
    uint8_t outbuf[sss_MLEN] = {0,};
    std::chrono::high_resolution_clock::time_point start,end;
    const uint64_t grain = 2; // Assume uniform steps of 2 (quadtree). TODO more procedural submap types

    std::memset(msgbuf,0,sss_MLEN);
    std::memset(outbuf,0,sss_MLEN);

    // std::cout << "DEBUG: entering sort_bin (" << j << "," << prev_i << ");" << std::endl;

    // Short circuits: Did we resolve the highest resolution possible? Then we're done either way.
    if (j > std::bit_width(params.coord_range)) return true;

    // Start from current bin (j,i). This will usually be 0,0, but the code is recursive.

    // Step 1: Get j-level share from vector registered with msgid. With uniform partitioning like quadtrees, this will be the j/grain element.
    cpp_share to_sort = registered[msgid][j/grain];

    // Step 2: If we have confirmed groups for the current level bins, test them in linear time.
    for (uint64_t i_children = 0; i_children < 1<<grain; i_children++) {
        uint64_t i = (prev_i << grain) + i_children;
        if (confirmed_sets[{j,i}].size() > 0){
            // easiest way to make sure everything is in contiguous memory for the SSS processing.
            std::vector<cpp_share> to_test(confirmed_sets[{j,i}].begin(), confirmed_sets[{j,i}].end()); 
            to_test[0] = to_sort;
            int msglen = std::snprintf((char*)msgbuf,sss_MLEN,"%d,%ld",(int)current_round,i);
            CryptoPrimitives::sss_share_reconstruct(outbuf,sss_MLEN,to_test.data()->data(),to_test.size()*sizeof(to_test[0]),params.threshold);
            // If decryption is successful and the shared secret matches the expected result:
            if (CryptoPrimitives::secure_compare(msgbuf,outbuf,msglen)) {
                lastObs = {j,i};
                // std::cout << "Row reconstruction success (linear time) for child " << j <<"," << i << std::endl;
                return (sort_bin(msgid,j+grain, i));
            } else {
                //std::cout << "(linear) cmp for child "<<i<<" failed: " << outbuf<< std::endl;
            }
        } // Else: no linear-time verification available. Check next child.
    }

    // Step 3: Combinations of unsorted shares belonging to the same parent i.
    if (unsorted_bins[{j,prev_i}].size() >= params.threshold -1) { // Short circuit: do we have enough samples to reconstruct?

        std::vector<uint64_t> unsorted_vec(unsorted_bins[{j,prev_i}].begin(), unsorted_bins[{j,prev_i}].end());      
        // We will always have the last element added (currently testing share), plus all combinatorial subgroups.
        CombinationGen gen(0,unsorted_bins[{j,prev_i}].size()-1,params.threshold-1); // t-1 elements.
        while (std::optional<std::vector<uint64_t>> combination = gen.next()){
            std::vector<cpp_share> subshare;
            for(uint64_t i : combination.value()){
                subshare.push_back(registered[unsorted_vec[i]][j/grain]);
            }
            subshare.push_back(to_sort);
            // Expected decryption result is C-string "ROUND,COORD"
            std::memset(msgbuf,0,sss_MLEN);
            std::memset(outbuf,0,sss_MLEN);

            // std::cout << "Testing combination ";
            // for (const auto& i : combination.value()) {
            //     std::cout << unsorted_vec[i] << " ";
            // }
            // std::cout << '\n';            

            CryptoPrimitives::sss_share_reconstruct(outbuf,sss_MLEN,subshare.data()->data(),subshare.size()*sizeof(subshare[0]),params.threshold);
            // std::cout << "- Decrypt res: " << outbuf << std::endl;
            // If decryption is successful and the shared secret matches the expected result:
            for (uint64_t child = 0; child < 1<<grain; child++){
                uint64_t coord = (prev_i << grain) + child;    
                int msglen = std::snprintf((char*)msgbuf,sss_MLEN,"%d,%ld",(int)current_round,coord);
                if (CryptoPrimitives::secure_compare(msgbuf,outbuf,msglen)) {
                    lastObs = {j,coord};
                    // std::cout << "Row reconstruction success (combinatorial) for child " << j <<"," << coord << std::endl;
                    // remove indices of this combination and place into confirmed and next tier of unsorted, if not top level
                    confirmed_sets[{j,coord}] = std::set(subshare.begin(), subshare.end());
                    uint64_t next_grain = j+grain;
                    if (next_grain <= std::bit_width(params.coord_range)){
                        for (auto i : combination.value()){
                        unsorted_bins[{next_grain, coord}].insert(unsorted_vec[i]);
                        }
                        // unsorted_bins[{next_grain, coord}].insert(msgid); // This will be added by sort_bin at the next level if it fails. Otherwise it would test itself.
                    }
                    // Now the loop over combination
                    for(uint64_t i : combination.value()){
                        unsorted_bins[{j,prev_i}].erase(unsorted_vec[i]);
                    }
                    return sort_bin(msgid,next_grain,coord);
                }
            }
        }
        // std::cout << "Tested all combinations, no match at this depth. " << std::endl;
    } else {
        // Otherwise, keep the new index in the unsorted bin and wait for a new message to unlock the threshold.
        // std::cout << "Not enough sample observations yet. Stored partial message. "<< std::endl;
    }
    unsorted_bins[{j,prev_i}].insert(msgid);
    // std::cout << "unsorted updated. Current val:";
    // for (const auto& element : unsorted_bins[{j,prev_i}]) {
    //     std::cout << element << " ";
    // }
    // std::cout << '\n';
    return false; // Reached if both previous non-trivial steps fail. Only partial match from previous step (j-grain).
}

std::pair<uint64_t,uint64_t> Reconstructor::get_psi() 
{
    return lastObs;
}

void Reconstructor::increment_round()
{
    current_round += 1;
    // Wipe round-specific information.
    for (auto r : registered) {
        r.clear();
    }
    unsorted_bins.clear();
    confirmed_sets.clear();
}

void Reconstructor::print_stats()
{
    if (std::getenv("PLOT_HELPER")){
        if (!std::strncmp(std::getenv("PLOT_HELPER"),"3",1)) {
            auto pre = "("+std::to_string(params.coord_range)+",";
            CryptoPrimitives::print_stats(row_dec_timings, pre);
        } else if (!std::strncmp(std::getenv("PLOT_HELPER"),"4",1)) {
            auto pre = "("+std::to_string(params.max_parties+1)+",";
            CryptoPrimitives::print_stats(reconstruction_timings, pre);
        } // Otherwise no-print.
    } else {        
        CryptoPrimitives::print_stats(row_dec_timings, "Row decryption");
        CryptoPrimitives::print_stats(reconstruction_timings, "Reconstruction");
    }

    // Print individual timings for reconstruction to create boxplots. This is a bit of a hack, but it works for now.
    if (std::getenv("PLOT_HELPER")){
        if (!std::strncmp(std::getenv("PLOT_HELPER"),"4",1)) {
            std::cout << "Reconstruction timings: ";
            for (const auto& timing : reconstruction_timings) {
                std::cout << timing.count() << ", ";
            }
            std::cout << std::endl;
        }
    }

    // Clear stats for next round of testing.

    row_dec_timings.clear();
    reconstruction_timings.clear();
}
