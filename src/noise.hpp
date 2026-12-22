// noise.hpp — physical noise, as it comes, and how random it looks. Three sources, none of them an algorithm:
//   RDSEED      the processor's own noise circuit. The chip evens it out before anyone can see it, and LOCKET says so.
//   the clock   how long the same small piece of work takes, in cycles: caches, memory and other programs make it waver.
//               Raw, and it looks it: far from even.
//   microphone  the lowest bits of a recording, only ever after a click, and nothing of it is kept.
// A key made here is never the noise alone: it is hashed together with the kernel's randomness, so a source that is
// weak, broken or listened to cannot make the key worse than any other.
#pragma once
#include "crypto.hpp"

#include <QProcess>

#include <array>
#include <cmath>
#if defined(__x86_64__)
#include <cpuid.h>
#include <x86intrin.h>
#endif

namespace noise {
using lk::Error;

enum class Source { Chip, Clock, Microphone };

#if defined(__x86_64__)
inline bool hasChip() { unsigned a = 0, b = 0, c = 0, d = 0; return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 18)); }
__attribute__((target("rdseed"))) inline QByteArray chip(int n) {
    QByteArray out;
    for (long tries = 0; out.size() < n;) {
        unsigned long long v = 0;
        if (_rdseed64_step(&v)) out.append(reinterpret_cast<const char*>(&v), 8);
        else if (++tries > 20000000) throw Error("the processor's noise circuit gave nothing");
        else _mm_pause();
    }
    out.truncate(n);
    return out;
}
inline quint64 ticks() { unsigned aux; return __rdtscp(&aux); }
inline void flush(const volatile void* p) { _mm_clflush(const_cast<const void*>(p)); }
#else
inline bool hasChip() { return false; }
inline QByteArray chip(int) { throw Error("this processor has no noise circuit LOCKET can ask"); }
inline quint64 ticks() { timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return quint64(t.tv_sec) * 1000000000 + quint64(t.tv_nsec); }
inline void flush(const volatile void*) {}
#endif
inline QByteArray clock(int n) {
    static volatile unsigned char mem[1 << 16];
    QByteArray out(n, Qt::Uninitialized);
    quint64 before = ticks();
    unsigned x = unsigned(before);
    for (int i = 0; i < n; ++i) {
        for (int k = 0; k < 16; ++k) { x = x * 1103515245u + 12345u; const unsigned at = (x >> 8) & 0xffff; mem[at] = static_cast<unsigned char>(mem[at] + 1); flush(&mem[(x >> 9) & 0xffff]); }
        const quint64 now = ticks();
        out[i] = char((now - before) & 0xff);
        before = now;
    }
    return out;
}

// What the tests say of a sample; `even` says what a fair source would show.
struct Tests { int bytes = 0; double chi = 0, ones = 0, serial = 0, minEntropy = 0; std::array<int, 16> spread{}; bool even = false; };
inline Tests look(const QByteArray& d) {
    Tests t;
    t.bytes = int(d.size());
    if (d.size() < 256) return t;
    std::array<double, 256> c{};
    double mean = 0, var = 0, cov = 0, most = 0;
    long bits = 0;
    for (char ch : d) { const unsigned char b = static_cast<unsigned char>(ch); c[b]++; bits += __builtin_popcount(b); mean += b; t.spread[b >> 4]++; }
    mean /= double(d.size());
    const double want = double(d.size()) / 256;
    for (double n : c) { t.chi += (n - want) * (n - want) / want; most = std::max(most, n); }
    for (qsizetype i = 0; i < d.size(); ++i) {
        const double a = static_cast<unsigned char>(d[i]) - mean;
        var += a * a;
        if (i + 1 < d.size()) cov += a * (static_cast<unsigned char>(d[i + 1]) - mean);
    }
    t.ones = double(bits) / (8.0 * double(d.size()));
    t.serial = var > 0 ? cov / var : 1;
    t.minEntropy = -std::log2(most / double(d.size()));
    // each within what one fair sample in a thousand goes past
    t.even = t.chi > 190 && t.chi < 330 && std::abs(t.ones - 0.5) * 2 * std::sqrt(8.0 * double(d.size())) < 3.3 && std::abs(t.serial) * std::sqrt(double(d.size())) < 3.3;
    return t;
}

// ---------------------------------------------------------------------------------------------- the coins
// Three coins a line, six lines, from the bottom: 6 changing yin, 7 yang, 8 yin, 9 changing yang. Each coin is one bit;
// a pair of raw bits decides it (01 heads, 10 tails, the like ones are thrown away), which takes out a source's leaning.
struct Cast { std::array<int, 6> lines{}; int bitsUsed = 0; bool done = false; };
inline Cast cast(const QByteArray& d) {
    Cast c;
    QList<int> coins;
    for (qsizetype i = 0; i < d.size() * 4 && coins.size() < 18; ++i) {
        const int pair = static_cast<unsigned char>(d[i / 4]) >> (2 * (i % 4)) & 3;
        c.bitsUsed += 2;
        if (pair == 1) coins.append(3); else if (pair == 2) coins.append(2);
    }
    if (coins.size() < 18) return c;
    for (int l = 0; l < 6; ++l) c.lines[size_t(l)] = coins[l * 3] + coins[l * 3 + 1] + coins[l * 3 + 2];
    c.done = true;
    return c;
}
inline int number(const std::array<int, 6>& lines, bool changed) {   // King Wen's, 1 to 64
    static constexpr int wen[8][8] = {                              // [upper][lower], a trigram's lines as bits from the bottom
        {2, 24, 7, 19, 15, 36, 46, 11}, {16, 51, 40, 54, 62, 55, 32, 34}, {8, 3, 29, 60, 39, 63, 48, 5}, {45, 17, 47, 58, 31, 49, 28, 43},
        {23, 27, 4, 41, 52, 22, 18, 26}, {35, 21, 64, 38, 56, 30, 50, 14}, {20, 42, 59, 61, 53, 37, 57, 9}, {12, 25, 6, 10, 33, 13, 44, 1}};
    int t[2] = {0, 0};
    for (int l = 0; l < 6; ++l) { const int v = lines[size_t(l)]; bool yang = v == 7 || v == 9; if (changed && (v == 6 || v == 9)) yang = !yang; if (yang) t[l / 3] |= 1 << (l % 3); }
    return wen[t[1]][t[0]];
}
struct Name { const char *han, *pinyin, *english; };
inline const Name& nameOf(int n) {
    static constexpr Name names[64] = {{"乾", "Qián", "The Creative"}, {"坤", "Kūn", "The Receptive"}, {"屯", "Zhūn", "Difficulty at the Start"}, {"蒙", "Méng", "Inexperience"}, {"需", "Xū", "Waiting"}, {"訟", "Sòng", "Conflict"}, {"師", "Shī", "The Army"}, {"比", "Bǐ", "Union"},
        {"小畜", "Xiǎo Chù", "Small Restraint"}, {"履", "Lǚ", "Treading"}, {"泰", "Tài", "Peace"}, {"否", "Pǐ", "Standstill"}, {"同人", "Tóng Rén", "Fellowship"}, {"大有", "Dà Yǒu", "Great Possession"}, {"謙", "Qiān", "Modesty"}, {"豫", "Yù", "Enthusiasm"},
        {"隨", "Suí", "Following"}, {"蠱", "Gǔ", "Decay"}, {"臨", "Lín", "Approach"}, {"觀", "Guān", "Contemplation"}, {"噬嗑", "Shì Kè", "Biting Through"}, {"賁", "Bì", "Grace"}, {"剝", "Bō", "Splitting Apart"}, {"復", "Fù", "Return"},
        {"無妄", "Wú Wàng", "Innocence"}, {"大畜", "Dà Chù", "Great Restraint"}, {"頤", "Yí", "Nourishment"}, {"大過", "Dà Guò", "Great Excess"}, {"坎", "Kǎn", "The Abyss"}, {"離", "Lí", "Fire"}, {"咸", "Xián", "Influence"}, {"恆", "Héng", "Duration"},
        {"遯", "Dùn", "Retreat"}, {"大壯", "Dà Zhuàng", "Great Power"}, {"晉", "Jìn", "Progress"}, {"明夷", "Míng Yí", "Darkening of the Light"}, {"家人", "Jiā Rén", "The Family"}, {"睽", "Kuí", "Opposition"}, {"蹇", "Jiǎn", "Obstruction"}, {"解", "Xiè", "Release"},
        {"損", "Sǔn", "Decrease"}, {"益", "Yì", "Increase"}, {"夬", "Guài", "Breakthrough"}, {"姤", "Gòu", "Encounter"}, {"萃", "Cuì", "Gathering"}, {"升", "Shēng", "Ascending"}, {"困", "Kùn", "Exhaustion"}, {"井", "Jǐng", "The Well"},
        {"革", "Gé", "Revolution"}, {"鼎", "Dǐng", "The Cauldron"}, {"震", "Zhèn", "Thunder"}, {"艮", "Gèn", "Keeping Still"}, {"漸", "Jiàn", "Gradual Progress"}, {"歸妹", "Guī Mèi", "The Marrying Maiden"}, {"豐", "Fēng", "Abundance"}, {"旅", "Lǚ", "The Wanderer"},
        {"巽", "Xùn", "Wind"}, {"兌", "Duì", "The Lake"}, {"渙", "Huàn", "Dispersion"}, {"節", "Jié", "Limitation"}, {"中孚", "Zhōng Fú", "Inner Truth"}, {"小過", "Xiǎo Guò", "Small Excess"}, {"既濟", "Jì Jì", "After Completion"}, {"未濟", "Wèi Jì", "Before Completion"}};
    return names[std::clamp(n, 1, 64) - 1];
}
// the seed is the noise's hash and nothing else: the same sample gives the same seed again
inline QByteArray seed(const QByteArray& sample) { return lk::sha256("LOCKET seed" + sample); }
inline QByteArray key(const QByteArray& sample) { return lk::hmac(GCRY_MD_SHA256, lk::random(32), "LOCKET key" + sample); }
}  // namespace noise
