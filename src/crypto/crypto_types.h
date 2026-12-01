#ifndef CRYPTO_TYPES
#define CRYPTO_TYPES


#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" {
    #include <sss.h>
}

typedef std::array<uint8_t, sss_SHARE_LEN> cpp_share;

// 4D Matrix for polynomial share catalog for the KH
template<typename T>
class Polymatrix {
    size_t d1, d2, d3, d4;
    std::vector<T> data;

public:
    Polymatrix(size_t a, size_t b, size_t c, size_t d)
        : d1(a), d2(b), d3(c), d4(d),
          data(a * b * c * d, T{})
    {}

    T& operator()(size_t i, size_t j, size_t k, size_t l) {
        return data[((i * d2 + j) * d3 + k) * d4 + l];
    }

    const T& operator()(size_t i, size_t j, size_t k, size_t l) const {
        return data[((i * d2 + j) * d3 + k) * d4 + l];
    }
};

// 3D Matrix for polynomial share catalog for the KH
template<typename T>
class Sharematrix {
    size_t d1, d2, d3;
    std::vector<T> data;

public:
    Sharematrix(size_t a, size_t b, size_t c)
        : d1(a), d2(b), d3(c),
          data(a * b * c, T{})
    {}

    Sharematrix(): d1(0), d2(0), d3(0), // instantiate as empty in struct, call resize later before using.
          data(0, T{}){}

    void resize(size_t a, size_t b, size_t c) {
        d1 = a;
        d2 = b;
        d3 = c;
        data.resize(a * b * c);
    }

    T& operator()(size_t i, size_t j, size_t k) {
        return data[(i * d2 + j) * d3 + k];
    }

    const T& operator()(size_t i, size_t j, size_t k) const {
        return data[(i * d2 + j) * d3 + k];
    }
};

typedef struct {
    uint64_t coord_range; 
    uint8_t max_parties;
    uint8_t max_rounds; 
    uint8_t threshold;
    Sharematrix<cpp_share> shareMatrix;
    uint8_t kG[32];
    uint8_t reconstructor_pubkey[32];
} participant_proto_data_t;

typedef struct {
    uint64_t coord_range; 
    uint8_t max_parties;
    uint8_t max_rounds; 
    uint8_t threshold;
    uint8_t kG[32];
    uint8_t reconstructor_privkey[32];
} reconstructor_proto_data_t;

#endif