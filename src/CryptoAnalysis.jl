"""
    CryptoAnalysis

Classical cryptanalysis and cipher-breaking toolkit for Julia. Provides
frequency analysis, index of coincidence, Kasiski examination, Caesar and
Vigenère cipher breaking, entropy calculation, chi-squared testing, XOR
analysis, Hamming distance, and English plaintext scoring.

# Quick Start
```julia
using CryptoAnalysis

# Break a Caesar cipher
plaintext, shift = break_caesar("KHOOR ZRUOG")
# ("HELLO WORLD", 3)

# Analyze letter frequencies
freq = frequency(\"HELLO WORLD\")

# Calculate entropy
e = entropy("some ciphertext")
```
"""
module CryptoAnalysis

export frequency, bigram_frequency, trigram_frequency,
       index_of_coincidence, kasiski_examination,
       caesar_encrypt, caesar_decrypt, break_caesar,
       vigenere_encrypt, vigenere_decrypt, break_vigenere,
       xor_encrypt, xor_decrypt, break_single_byte_xor, break_repeating_key_xor,
       entropy, chi_squared, chi_squared_test,
       hamming_distance, english_score, is_likely_english,
       detect_key_length, letter_only

# ─────────────────────────────────────────────────────────────────────────────
#                              CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

"""Expected English letter frequencies (A-Z), from large corpus analysis."""
const ENGLISH_FREQ = Dict{Char, Float64}(
    'A' => 0.08167, 'B' => 0.01492, 'C' => 0.02782, 'D' => 0.04253,
    'E' => 0.12702, 'F' => 0.02228, 'G' => 0.02015, 'H' => 0.06094,
    'I' => 0.06966, 'J' => 0.00153, 'K' => 0.00772, 'L' => 0.04025,
    'M' => 0.02406, 'N' => 0.06749, 'O' => 0.07507, 'P' => 0.01929,
    'Q' => 0.00095, 'R' => 0.05987, 'S' => 0.06327, 'T' => 0.09056,
    'U' => 0.02758, 'V' => 0.00978, 'W' => 0.02360, 'X' => 0.00150,
    'Y' => 0.01974, 'Z' => 0.00074,
)

"""Expected English index of coincidence (~0.0667 for English text)."""
const ENGLISH_IOC = 0.0667

"""Common English bigrams."""
const COMMON_BIGRAMS = [
    "TH", "HE", "IN", "ER", "AN", "RE", "ON", "AT", "EN", "ND",
    "TI", "ES", "OR", "TE", "OF", "ED", "IS", "IT", "AL", "AR",
]

"""Common English trigrams."""
const COMMON_TRIGRAMS = [
    "THE", "AND", "ING", "HER", "HAT", "HIS", "THA", "ERE", "FOR", "ENT",
    "ION", "TER", "WAS", "YOU", "ITH", "VER", "ALL", "WIT", "THI", "TIO",
]

# ─────────────────────────────────────────────────────────────────────────────
#                              TEXT UTILITIES
# ─────────────────────────────────────────────────────────────────────────────

"""
    letter_only(text) -> String

Strip non-letter characters and convert to uppercase.
"""
function letter_only(text::AbstractString)::String
    return uppercase(filter(isletter, text))
end

# ─────────────────────────────────────────────────────────────────────────────
#                              FREQUENCY ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

"""
    frequency(text; normalize=true) -> Dict{Char, Float64}

Compute single-character frequency distribution of letters in `text`.
Non-letter characters are ignored. Letters are uppercased.

If `normalize=true`, frequencies are normalized to sum to 1.0.
If `normalize=false`, raw counts are returned as Float64.
"""
function frequency(text::AbstractString; normalize::Bool=true)::Dict{Char, Float64}
    counts = Dict{Char, Float64}()
    total = 0.0

    for c in text
        if isletter(c)
            uc = uppercase(c)
            counts[uc] = get(counts, uc, 0.0) + 1.0
            total += 1.0
        end
    end

    if normalize && total > 0
        for k in keys(counts)
            counts[k] /= total
        end
    end

    return counts
end

"""
    bigram_frequency(text; normalize=true) -> Dict{String, Float64}

Compute bigram (two-letter pair) frequency distribution.
Only consecutive letter pairs are counted.
"""
function bigram_frequency(text::AbstractString; normalize::Bool=true)::Dict{String, Float64}
    clean = letter_only(text)
    counts = Dict{String, Float64}()
    total = 0.0

    for i in 1:(length(clean) - 1)
        bg = clean[i:i+1]
        counts[bg] = get(counts, bg, 0.0) + 1.0
        total += 1.0
    end

    if normalize && total > 0
        for k in keys(counts)
            counts[k] /= total
        end
    end

    return counts
end

"""
    trigram_frequency(text; normalize=true) -> Dict{String, Float64}

Compute trigram (three-letter group) frequency distribution.
"""
function trigram_frequency(text::AbstractString; normalize::Bool=true)::Dict{String, Float64}
    clean = letter_only(text)
    counts = Dict{String, Float64}()
    total = 0.0

    for i in 1:(length(clean) - 2)
        tg = clean[i:i+2]
        counts[tg] = get(counts, tg, 0.0) + 1.0
        total += 1.0
    end

    if normalize && total > 0
        for k in keys(counts)
            counts[k] /= total
        end
    end

    return counts
end

# ─────────────────────────────────────────────────────────────────────────────
#                              INDEX OF COINCIDENCE
# ─────────────────────────────────────────────────────────────────────────────

"""
    index_of_coincidence(text) -> Float64

Calculate the Index of Coincidence (IC) of the text. The IC measures the
probability that two randomly chosen letters from the text are the same.

- English text: IC ≈ 0.0667
- Random text: IC ≈ 0.0385 (1/26)

This is used to determine whether a cipher is monoalphabetic or polyalphabetic,
and to estimate key lengths for polyalphabetic ciphers.
"""
function index_of_coincidence(text::AbstractString)::Float64
    clean = letter_only(text)
    n = length(clean)
    n <= 1 && return 0.0

    freq = frequency(clean; normalize=false)
    ic = 0.0
    for (_, count) in freq
        ic += count * (count - 1)
    end
    ic /= (n * (n - 1))

    return ic
end

# ─────────────────────────────────────────────────────────────────────────────
#                              KASISKI EXAMINATION
# ─────────────────────────────────────────────────────────────────────────────

"""
    kasiski_examination(text; min_length=3, max_length=20) -> Dict{Int, Int}

Perform Kasiski examination to find likely key lengths of a polyalphabetic
cipher. Finds repeated substrings in the ciphertext and computes the GCD
of the distances between repetitions.

Returns a dictionary mapping candidate key lengths to their frequency
of occurrence. Higher counts suggest more likely key lengths.
"""
function kasiski_examination(text::AbstractString;
                              min_length::Int=3,
                              max_length::Int=20)::Dict{Int, Int}
    clean = letter_only(text)
    n = length(clean)
    distances = Int[]

    # Find repeated substrings of various lengths
    for substr_len in min_length:min(max_length, n ÷ 2)
        seen = Dict{String, Vector{Int}}()
        for i in 1:(n - substr_len + 1)
            sub = clean[i:i+substr_len-1]
            if haskey(seen, sub)
                push!(seen[sub], i)
            else
                seen[sub] = [i]
            end
        end

        for (_, positions) in seen
            length(positions) < 2 && continue
            for i in 1:length(positions)
                for j in (i+1):length(positions)
                    push!(distances, positions[j] - positions[i])
                end
            end
        end
    end

    # Factor all distances and count factor occurrences
    factor_counts = Dict{Int, Int}()
    for d in distances
        for f in _factors(d)
            if f >= 2 && f <= n
                factor_counts[f] = get(factor_counts, f, 0) + 1
            end
        end
    end

    return factor_counts
end

"""
    detect_key_length(text; max_key_length=30) -> Vector{Tuple{Int, Float64}}

Detect likely key lengths for a polyalphabetic cipher using the IoC method.
Splits the text into groups based on assumed key length and computes the
average IoC for each grouping. Key lengths producing IoC close to English
(~0.0667) are most likely.

Returns sorted vector of (key_length, avg_ioc) tuples, best candidates first.
"""
function detect_key_length(text::AbstractString;
                           max_key_length::Int=30)::Vector{Tuple{Int, Float64}}
    clean = letter_only(text)
    n = length(clean)
    results = Tuple{Int, Float64}[]

    for kl in 2:min(max_key_length, n ÷ 3)
        # Split into kl groups
        total_ic = 0.0
        for g in 1:kl
            group = clean[g:kl:end]
            total_ic += index_of_coincidence(group)
        end
        avg_ic = total_ic / kl
        push!(results, (kl, avg_ic))
    end

    # Sort by IoC closest to English
    sort!(results; by=x -> abs(x[2] - ENGLISH_IOC))
    return results
end

"""Compute all factors of n."""
function _factors(n::Int)::Vector{Int}
    factors = Int[]
    for i in 1:isqrt(n)
        if n % i == 0
            push!(factors, i)
            if i != n ÷ i
                push!(factors, n ÷ i)
            end
        end
    end
    return sort(factors)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              CAESAR CIPHER
# ─────────────────────────────────────────────────────────────────────────────

"""
    caesar_encrypt(text, shift) -> String

Encrypt text using Caesar cipher with the given shift (0-25).
Only letters are shifted; other characters pass through unchanged.
"""
function caesar_encrypt(text::AbstractString, shift::Int)::String
    shift = mod(shift, 26)
    result = Char[]

    for c in text
        if isletter(c)
            base = isuppercase(c) ? 'A' : 'a'
            push!(result, Char(base + mod(Int(c) - Int(base) + shift, 26)))
        else
            push!(result, c)
        end
    end

    return String(result)
end

"""
    caesar_decrypt(text, shift) -> String

Decrypt Caesar cipher text with the given shift.
"""
function caesar_decrypt(text::AbstractString, shift::Int)::String
    return caesar_encrypt(text, 26 - mod(shift, 26))
end

"""
    break_caesar(ciphertext) -> Tuple{String, Int}

Break a Caesar cipher by trying all 26 shifts and scoring each
decryption for English-likeness.

Returns (best_plaintext, shift) tuple.
"""
function break_caesar(ciphertext::AbstractString)::Tuple{String, Int}
    best_score = -Inf
    best_text = ciphertext
    best_shift = 0

    for shift in 0:25
        decrypted = caesar_decrypt(ciphertext, shift)
        score = english_score(decrypted)
        if score > best_score
            best_score = score
            best_text = decrypted
            best_shift = shift
        end
    end

    return (best_text, best_shift)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              VIGENÈRE CIPHER
# ─────────────────────────────────────────────────────────────────────────────

"""
    vigenere_encrypt(text, key) -> String

Encrypt text using the Vigenère cipher with the given alphabetic key.
Non-letter characters pass through unchanged and don't advance the key position.
"""
function vigenere_encrypt(text::AbstractString, key::AbstractString)::String
    key_upper = letter_only(key)
    isempty(key_upper) && error("Key must contain at least one letter")
    key_len = length(key_upper)
    result = Char[]
    ki = 1

    for c in text
        if isletter(c)
            base = isuppercase(c) ? 'A' : 'a'
            shift = Int(key_upper[ki]) - Int('A')
            push!(result, Char(base + mod(Int(c) - Int(base) + shift, 26)))
            ki = ki % key_len + 1
        else
            push!(result, c)
        end
    end

    return String(result)
end

"""
    vigenere_decrypt(text, key) -> String

Decrypt Vigenère cipher text with the given key.
"""
function vigenere_decrypt(text::AbstractString, key::AbstractString)::String
    key_upper = letter_only(key)
    isempty(key_upper) && error("Key must contain at least one letter")
    # Invert the key
    inv_key = String([Char('A' + mod(26 - (Int(c) - Int('A')), 26)) for c in key_upper])
    return vigenere_encrypt(text, inv_key)
end

"""
    break_vigenere(ciphertext; max_key_length=20) -> Tuple{String, String}

Break a Vigenère cipher using IoC-based key length detection followed by
frequency analysis of each column.

Returns (plaintext, key) tuple.
"""
function break_vigenere(ciphertext::AbstractString;
                        max_key_length::Int=20)::Tuple{String, String}
    clean = letter_only(ciphertext)
    n = length(clean)
    n < 4 && return (ciphertext, "A")

    # Detect key length
    candidates = detect_key_length(clean; max_key_length=max_key_length)
    isempty(candidates) && return (ciphertext, "A")

    # Try top 3 key length candidates
    best_score = -Inf
    best_text = ciphertext
    best_key = "A"

    for (kl, _) in candidates[1:min(3, length(candidates))]
        # For each position in the key, find the best shift
        key_chars = Char[]
        for g in 1:kl
            group = clean[g:kl:end]
            _, shift = break_caesar(group)
            push!(key_chars, Char('A' + shift))
        end
        key = String(key_chars)

        decrypted = vigenere_decrypt(ciphertext, key)
        score = english_score(decrypted)
        if score > best_score
            best_score = score
            best_text = decrypted
            best_key = key
        end
    end

    return (best_text, best_key)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              XOR ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

"""
    xor_encrypt(data, key) -> Vector{UInt8}

XOR encrypt/decrypt data with a repeating key.
"""
function xor_encrypt(data::Vector{UInt8}, key::Vector{UInt8})::Vector{UInt8}
    isempty(key) && error("Key must not be empty")
    klen = length(key)
    return UInt8[data[i] ⊻ key[mod1(i, klen)] for i in eachindex(data)]
end

"""Alias for xor_encrypt (XOR is symmetric)."""
xor_decrypt(data::Vector{UInt8}, key::Vector{UInt8}) = xor_encrypt(data, key)

"""
    xor_encrypt(text, key) -> Vector{UInt8}

XOR encrypt a string with a string key.
"""
function xor_encrypt(text::AbstractString, key::AbstractString)::Vector{UInt8}
    return xor_encrypt(Vector{UInt8}(text), Vector{UInt8}(key))
end

"""
    break_single_byte_xor(data) -> Tuple{Vector{UInt8}, UInt8, Float64}

Break a single-byte XOR cipher by trying all 256 possible key bytes.
Returns (decrypted_data, key_byte, score).
"""
function break_single_byte_xor(data::Vector{UInt8})::Tuple{Vector{UInt8}, UInt8, Float64}
    best_score = -Inf
    best_data = data
    best_key = UInt8(0)

    for key in UInt8(0):UInt8(255)
        decrypted = xor_encrypt(data, UInt8[key])
        # Only score if result looks like text
        score = _byte_english_score(decrypted)
        if score > best_score
            best_score = score
            best_data = decrypted
            best_key = key
        end
    end

    return (best_data, best_key, best_score)
end

"""
    break_repeating_key_xor(data; max_key_length=40) -> Tuple{Vector{UInt8}, Vector{UInt8}}

Break a repeating-key XOR cipher using Hamming distance for key length
detection and single-byte XOR breaking for each key byte.

Returns (decrypted_data, key).
"""
function break_repeating_key_xor(data::Vector{UInt8};
                                  max_key_length::Int=40)::Tuple{Vector{UInt8}, Vector{UInt8}}
    n = length(data)
    n < 4 && return (data, UInt8[0x00])

    # Find key length using normalized Hamming distance
    distances = Tuple{Int, Float64}[]
    for kl in 2:min(max_key_length, n ÷ 4)
        # Compare first several blocks
        num_blocks = min(n ÷ kl, 4)
        total_dist = 0.0
        comparisons = 0
        for i in 0:(num_blocks - 2)
            for j in (i+1):(num_blocks - 1)
                b1 = data[(i*kl+1):((i+1)*kl)]
                b2 = data[(j*kl+1):((j+1)*kl)]
                total_dist += hamming_distance(b1, b2) / kl
                comparisons += 1
            end
        end
        avg_dist = comparisons > 0 ? total_dist / comparisons : Inf
        push!(distances, (kl, avg_dist))
    end

    sort!(distances; by=x -> x[2])
    isempty(distances) && return (data, UInt8[0x00])

    # Collect candidate key lengths: top candidates + their divisors
    candidate_kls = Set{Int}()
    for (kl, _) in distances[1:min(5, length(distances))]
        push!(candidate_kls, kl)
        # Also try all divisors >= 2
        for d in 2:(kl-1)
            if kl % d == 0
                push!(candidate_kls, d)
            end
        end
    end

    # Try all candidate key lengths
    best_score = -Inf
    best_data = data
    best_key = UInt8[0x00]

    for kl in candidate_kls
        # Break each byte of the key
        key = UInt8[]
        for g in 1:kl
            group = data[g:kl:end]
            _, kb, _ = break_single_byte_xor(group)
            push!(key, kb)
        end

        decrypted = xor_encrypt(data, key)
        score = _byte_english_score(decrypted)
        # Slight preference for shorter keys (Occam's razor)
        score -= kl * 0.1
        if score > best_score
            best_score = score
            best_data = decrypted
            best_key = key
        end
    end

    return (best_data, best_key)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              ENTROPY
# ─────────────────────────────────────────────────────────────────────────────

"""
    entropy(text) -> Float64

Calculate the Shannon entropy of the text in bits per character.
Higher entropy indicates more randomness (encrypted/compressed data).

- English text: ~3.5-4.5 bits
- Random data: ~7.5-8.0 bits (for bytes)
"""
function entropy(text::AbstractString)::Float64
    isempty(text) && return 0.0
    counts = Dict{Char, Int}()
    total = 0

    for c in text
        counts[c] = get(counts, c, 0) + 1
        total += 1
    end

    h = 0.0
    for (_, count) in counts
        p = count / total
        if p > 0
            h -= p * log2(p)
        end
    end

    return h
end

"""
    entropy(data::Vector{UInt8}) -> Float64

Calculate the Shannon entropy of raw byte data in bits per byte.
"""
function entropy(data::Vector{UInt8})::Float64
    isempty(data) && return 0.0
    counts = zeros(Int, 256)
    for b in data
        counts[b + 1] += 1
    end

    total = length(data)
    h = 0.0
    for count in counts
        count == 0 && continue
        p = count / total
        h -= p * log2(p)
    end

    return h
end

# ─────────────────────────────────────────────────────────────────────────────
#                              CHI-SQUARED TEST
# ─────────────────────────────────────────────────────────────────────────────

"""
    chi_squared(observed, expected) -> Float64

Compute the chi-squared statistic between observed and expected frequency
distributions. Lower values indicate better fit.

Both arguments should be dictionaries mapping categories to frequencies
(normalized or counts, but both must use the same scale).
"""
function chi_squared(observed::Dict{K, Float64},
                     expected::Dict{K, Float64}) where K
    χ² = 0.0
    for (k, exp_val) in expected
        obs_val = get(observed, k, 0.0)
        if exp_val > 0
            χ² += (obs_val - exp_val)^2 / exp_val
        end
    end
    # Account for observed categories not in expected
    for (k, obs_val) in observed
        if !haskey(expected, k) && obs_val > 0
            χ² += obs_val^2  # expected = 0
        end
    end
    return χ²
end

"""
    chi_squared_test(text) -> Float64

Compute the chi-squared statistic of the text's letter frequencies against
expected English letter frequencies. Lower values indicate more English-like text.
"""
function chi_squared_test(text::AbstractString)::Float64
    clean = letter_only(text)
    isempty(clean) && return Inf
    n = Float64(length(clean))

    observed = frequency(clean; normalize=false)
    χ² = 0.0
    for (letter, exp_freq) in ENGLISH_FREQ
        expected_count = exp_freq * n
        observed_count = get(observed, letter, 0.0)
        if expected_count > 0
            χ² += (observed_count - expected_count)^2 / expected_count
        end
    end

    return χ²
end

# ─────────────────────────────────────────────────────────────────────────────
#                              HAMMING DISTANCE
# ─────────────────────────────────────────────────────────────────────────────

"""
    hamming_distance(a, b) -> Int

Compute the Hamming distance (number of differing bits) between two
byte sequences. If lengths differ, only the common prefix is compared
and the extra bytes add 8 bits each.
"""
function hamming_distance(a::Vector{UInt8}, b::Vector{UInt8})::Int
    min_len = min(length(a), length(b))
    dist = 0
    for i in 1:min_len
        dist += count_ones(a[i] ⊻ b[i])
    end
    # Extra bytes count as 8 bits difference each
    dist += 8 * abs(length(a) - length(b))
    return dist
end

"""
    hamming_distance(a::AbstractString, b::AbstractString) -> Int

Compute the Hamming distance between two strings (bitwise on UTF-8 bytes).
"""
function hamming_distance(a::AbstractString, b::AbstractString)::Int
    return hamming_distance(Vector{UInt8}(a), Vector{UInt8}(b))
end

# ─────────────────────────────────────────────────────────────────────────────
#                              ENGLISH SCORING
# ─────────────────────────────────────────────────────────────────────────────

"""
    english_score(text) -> Float64

Score text for English-likeness using letter frequency correlation.
Higher scores indicate more English-like text.

The score is computed by comparing letter frequencies against known
English letter frequencies, penalizing non-printable characters, and
rewarding common English patterns.
"""
function english_score(text::AbstractString)::Float64
    isempty(text) && return 0.0
    clean = letter_only(text)
    isempty(clean) && return -100.0

    # Letter frequency correlation
    freq = frequency(clean; normalize=true)
    score = 0.0
    for (letter, expected) in ENGLISH_FREQ
        observed = get(freq, letter, 0.0)
        # Reward correlation, penalize deviation
        score -= (observed - expected)^2 * 100
    end

    # Bonus for common letters being frequent
    for c in ['E', 'T', 'A', 'O', 'I', 'N', 'S', 'H', 'R']
        if get(freq, c, 0.0) > 0.03
            score += 1.0
        end
    end

    # Penalty for non-printable / non-ASCII characters
    for c in text
        if !isprint(c) && c != '\n' && c != '\r' && c != '\t'
            score -= 10.0
        end
    end

    # Bonus for spaces (typical ~15-20% of English text)
    space_ratio = count(c -> c == ' ', text) / length(text)
    if 0.10 <= space_ratio <= 0.25
        score += 5.0
    end

    return score
end

"""
    is_likely_english(text; threshold=-5.0) -> Bool

Determine if text is likely English based on english_score.
"""
function is_likely_english(text::AbstractString; threshold::Float64=-5.0)::Bool
    return english_score(text) > threshold
end

"""Score raw bytes for English-likeness."""
function _byte_english_score(data::Vector{UInt8})::Float64
    # Check if data is valid text
    score = 0.0
    printable = 0
    letters = 0
    spaces = 0

    for b in data
        if b == UInt8(' ')
            spaces += 1
            printable += 1
        elseif UInt8('a') <= b <= UInt8('z') || UInt8('A') <= b <= UInt8('Z')
            letters += 1
            printable += 1
        elseif UInt8('0') <= b <= UInt8('9') || b in UInt8.(['.', ',', '!', '?', '\'', '"', '-', ':', ';', '(', ')', '\n', '\r', '\t'])
            printable += 1
        elseif b < 0x20 || b > 0x7E
            score -= 10.0
        end
    end

    n = length(data)
    n == 0 && return 0.0

    # Ratio-based scoring
    printable_ratio = printable / n
    letter_ratio = letters / n
    space_ratio = spaces / n

    score += printable_ratio * 20.0
    score += letter_ratio * 15.0

    if 0.10 <= space_ratio <= 0.25
        score += 5.0
    end

    # Letter frequency analysis
    if letters > 3
        text = String(filter(b -> UInt8('a') <= b <= UInt8('z') || UInt8('A') <= b <= UInt8('Z'), data))
        freq = frequency(text; normalize=true)
        for (letter, expected) in ENGLISH_FREQ
            observed = get(freq, letter, 0.0)
            score -= (observed - expected)^2 * 50
        end
    end

    return score
end

end # module CryptoAnalysis
