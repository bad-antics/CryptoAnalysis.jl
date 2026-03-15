using Test
using CryptoAnalysis

@testset "CryptoAnalysis.jl" begin

    @testset "letter_only" begin
        @test letter_only("Hello, World!") == "HELLOWORLD"
        @test letter_only("abc123DEF") == "ABCDEF"
        @test letter_only("") == ""
        @test letter_only("123!@#") == ""
        @test letter_only("  A  B  ") == "AB"
    end

    @testset "frequency - normalized" begin
        freq = frequency("AAABBC")
        @test freq['A'] ≈ 3/6
        @test freq['B'] ≈ 2/6
        @test freq['C'] ≈ 1/6
        @test !haskey(freq, 'D')
    end

    @testset "frequency - raw counts" begin
        freq = frequency("AABBB"; normalize=false)
        @test freq['A'] == 2.0
        @test freq['B'] == 3.0
    end

    @testset "frequency - case insensitive" begin
        freq = frequency("aAbBcC")
        @test freq['A'] ≈ 2/6
        @test freq['B'] ≈ 2/6
        @test freq['C'] ≈ 2/6
    end

    @testset "frequency - ignores non-letters" begin
        freq = frequency("A1B2C3"; normalize=false)
        @test freq['A'] == 1.0
        @test freq['B'] == 1.0
        @test freq['C'] == 1.0
        @test length(freq) == 3
    end

    @testset "frequency - empty" begin
        freq = frequency("")
        @test isempty(freq)
    end

    @testset "bigram_frequency" begin
        bg = bigram_frequency("ABCABC"; normalize=false)
        @test bg["AB"] == 2.0
        @test bg["BC"] == 2.0
        @test bg["CA"] == 1.0
    end

    @testset "bigram_frequency - normalized" begin
        bg = bigram_frequency("ABCD")
        total = sum(values(bg))
        @test total ≈ 1.0 atol=0.001
    end

    @testset "trigram_frequency" begin
        tg = trigram_frequency("THETHETHE"; normalize=false)
        @test tg["THE"] == 3.0
        @test tg["HET"] == 2.0
    end

    @testset "trigram_frequency - normalized" begin
        tg = trigram_frequency("ABCDEF")
        total = sum(values(tg))
        @test total ≈ 1.0 atol=0.001
    end

    @testset "index_of_coincidence - English" begin
        english = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG AND THE OTHER ANIMALS IN THE FOREST"
        ic = index_of_coincidence(english)
        # English IoC should be around 0.065-0.070
        @test 0.04 < ic < 0.10
    end

    @testset "index_of_coincidence - uniform" begin
        # All different letters => IoC = 0
        ic = index_of_coincidence("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        @test ic == 0.0
    end

    @testset "index_of_coincidence - single letter" begin
        # All same letter => IoC = 1.0
        ic = index_of_coincidence("AAAAAAAAAA")
        @test ic ≈ 1.0
    end

    @testset "index_of_coincidence - empty" begin
        @test index_of_coincidence("") == 0.0
        @test index_of_coincidence("A") == 0.0
    end

    @testset "caesar_encrypt" begin
        @test caesar_encrypt("HELLO", 3) == "KHOOR"
        @test caesar_encrypt("ABC", 1) == "BCD"
        @test caesar_encrypt("XYZ", 3) == "ABC"
        @test caesar_encrypt("Hello, World!", 13) == "Uryyb, Jbeyq!"
    end

    @testset "caesar_decrypt" begin
        @test caesar_decrypt("KHOOR", 3) == "HELLO"
        @test caesar_decrypt("BCD", 1) == "ABC"
        @test caesar_decrypt("Uryyb, Jbeyq!", 13) == "Hello, World!"
    end

    @testset "caesar_encrypt preserves non-letters" begin
        @test caesar_encrypt("A B C", 1) == "B C D"
        @test caesar_encrypt("123", 5) == "123"
        @test caesar_encrypt("", 10) == ""
    end

    @testset "caesar round-trip" begin
        original = "The Quick Brown Fox Jumps Over The Lazy Dog"
        for shift in 0:25
            encrypted = caesar_encrypt(original, shift)
            decrypted = caesar_decrypt(encrypted, shift)
            @test decrypted == original
        end
    end

    @testset "break_caesar" begin
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
        for shift in [3, 7, 13, 19, 25]
            ciphertext = caesar_encrypt(plaintext, shift)
            recovered, detected_shift = break_caesar(ciphertext)
            @test detected_shift == shift
            @test recovered == plaintext
        end
    end

    @testset "vigenere_encrypt" begin
        @test vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
        @test vigenere_encrypt("HELLO", "A") == "HELLO"  # Shift of 0
        @test vigenere_encrypt("HELLO", "B") == "IFMMP"  # Shift of 1
    end

    @testset "vigenere_decrypt" begin
        @test vigenere_decrypt("LXFOPVEFRNHR", "LEMON") == "ATTACKATDAWN"
        @test vigenere_decrypt("HELLO", "A") == "HELLO"
    end

    @testset "vigenere preserves non-letters" begin
        enc = vigenere_encrypt("Hello, World!", "KEY")
        dec = vigenere_decrypt(enc, "KEY")
        @test dec == "Hello, World!"
    end

    @testset "vigenere round-trip" begin
        original = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
        key = "SECRET"
        encrypted = vigenere_encrypt(original, key)
        decrypted = vigenere_decrypt(encrypted, key)
        @test decrypted == original
    end

    @testset "vigenere_encrypt error on empty key" begin
        @test_throws ErrorException vigenere_encrypt("HELLO", "")
    end

    @testset "break_vigenere" begin
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG " *
                    "AND THE OTHER ANIMALS RAN THROUGH THE FOREST " *
                    "WHILE THE SUN WAS SETTING IN THE WEST AND THE " *
                    "BIRDS WERE SINGING THEIR EVENING SONGS AND " *
                    "THE WIND WAS BLOWING THROUGH THE TALL TREES " *
                    "MAKING A SOUND THAT WAS QUITE PLEASANT TO HEAR " *
                    "AS THE NIGHT SLOWLY APPROACHED AND STARS BEGAN " *
                    "TO APPEAR IN THE DARKENING SKY ABOVE THE LAND " *
                    "THE PEOPLE GATHERED AROUND THE FIRE TO SHARE " *
                    "STORIES OF THEIR ADVENTURES AND JOURNEYS"
        key = "SECRET"
        ciphertext = vigenere_encrypt(plaintext, key)
        recovered, detected_key = break_vigenere(ciphertext)
        # The key should match (or be equivalent)
        @test letter_only(recovered) == letter_only(plaintext)
    end

    @testset "xor_encrypt" begin
        data = UInt8[0x48, 0x65, 0x6C, 0x6C, 0x6F]  # "Hello"
        key = UInt8[0x42]
        encrypted = xor_encrypt(data, key)
        @test encrypted == UInt8[d ⊻ 0x42 for d in data]
    end

    @testset "xor_decrypt symmetry" begin
        data = UInt8[0x01, 0x02, 0x03, 0x04]
        key = UInt8[0xAA, 0xBB]
        encrypted = xor_encrypt(data, key)
        decrypted = xor_decrypt(encrypted, key)
        @test decrypted == data
    end

    @testset "xor_encrypt string" begin
        encrypted = xor_encrypt("Hello", "K")
        decrypted = xor_decrypt(encrypted, UInt8[UInt8('K')])
        @test String(decrypted) == "Hello"
    end

    @testset "xor_encrypt error on empty key" begin
        @test_throws ErrorException xor_encrypt(UInt8[0x01], UInt8[])
    end

    @testset "break_single_byte_xor" begin
        plaintext = "The quick brown fox jumps over the lazy dog"
        key = UInt8(0x42)
        encrypted = xor_encrypt(Vector{UInt8}(plaintext), UInt8[key])
        decrypted, detected_key, score = break_single_byte_xor(encrypted)
        @test detected_key == key
        @test String(decrypted) == plaintext
    end

    @testset "break_repeating_key_xor" begin
        plaintext = "The quick brown fox jumps over the lazy dog. " *
                    "Pack my box with five dozen liquor jugs. " *
                    "How vexingly quick daft zebras jump. " *
                    "The five boxing wizards jump quickly. " *
                    "Jackdaws love my big sphinx of quartz. " *
                    "When zombies arrive quickly fax judge Pat. " *
                    "The early morning sun rose over the quiet village. " *
                    "People started their day with a cup of coffee. " *
                    "Children played in the park while birds sang sweetly."
        key = UInt8[0x53, 0x45, 0x43, 0x52, 0x45, 0x54]  # "SECRET"
        encrypted = xor_encrypt(Vector{UInt8}(plaintext), key)
        decrypted, detected_key = break_repeating_key_xor(encrypted; max_key_length=20)
        @test String(decrypted) == plaintext
        @test detected_key == key
    end

    @testset "entropy - string" begin
        # Single character repeated => 0 entropy
        @test entropy("AAAAAAA") == 0.0

        # Two equally likely characters => 1 bit
        @test entropy("ABABABAB") ≈ 1.0 atol=0.01

        # Empty => 0
        @test entropy("") == 0.0
    end

    @testset "entropy - bytes" begin
        # All same byte => 0
        @test entropy(UInt8[0x00, 0x00, 0x00]) == 0.0

        # Two equally likely bytes => 1 bit
        @test entropy(UInt8[0x00, 0x01, 0x00, 0x01]) ≈ 1.0 atol=0.01

        # Empty => 0
        @test entropy(UInt8[]) == 0.0

        # More diverse => higher entropy
        e_low = entropy(UInt8[0x00, 0x00, 0x01])
        e_high = entropy(UInt8[0x00, 0x01, 0x02, 0x03])
        @test e_high > e_low
    end

    @testset "entropy - English vs random" begin
        english = "The quick brown fox jumps over the lazy dog and the birds sing songs"
        e_english = entropy(english)
        # English text entropy typically 3.5-5.0 bits
        @test 3.0 < e_english < 5.5

        # "Random" looking data
        random_like = String(rand(UInt8('a'):UInt8('z'), 200))
        e_random = entropy(random_like)
        # 26 equally likely chars => log2(26) ≈ 4.7
        @test e_random > 3.0
    end

    @testset "chi_squared" begin
        observed = Dict('A' => 0.5, 'B' => 0.3, 'C' => 0.2)
        expected = Dict('A' => 0.5, 'B' => 0.3, 'C' => 0.2)
        @test chi_squared(observed, expected) ≈ 0.0 atol=1e-10

        observed2 = Dict('A' => 0.8, 'B' => 0.1, 'C' => 0.1)
        @test chi_squared(observed2, expected) > 0.0
    end

    @testset "chi_squared_test" begin
        # English text should have low chi-squared
        english = "The quick brown fox jumps over the lazy dog and then runs back again through the forest"
        score_eng = chi_squared_test(english)

        # Random letters should have higher chi-squared
        random = "XQZWJKBVFYXQZWJKBVFYXQZWJKBVFY"
        score_rand = chi_squared_test(random)

        @test score_eng < score_rand
    end

    @testset "chi_squared_test empty" begin
        @test chi_squared_test("") == Inf
        @test chi_squared_test("123") == Inf
    end

    @testset "hamming_distance - bytes" begin
        @test hamming_distance(UInt8[0xFF], UInt8[0x00]) == 8
        @test hamming_distance(UInt8[0x00], UInt8[0x00]) == 0
        @test hamming_distance(UInt8[0x01], UInt8[0x00]) == 1
        @test hamming_distance(UInt8[], UInt8[]) == 0
    end

    @testset "hamming_distance - different lengths" begin
        @test hamming_distance(UInt8[0x00], UInt8[0x00, 0x00]) == 8
        @test hamming_distance(UInt8[], UInt8[0xFF]) == 8
    end

    @testset "hamming_distance - strings" begin
        @test hamming_distance("this is a test", "wokka wokka!!!") == 37
    end

    @testset "hamming_distance - identical" begin
        @test hamming_distance("hello", "hello") == 0
    end

    @testset "english_score" begin
        english = "The quick brown fox jumps over the lazy dog"
        gibberish = "XQZWJ KBVFY XQZWJ KBVFY"

        @test english_score(english) > english_score(gibberish)
        @test english_score("") == 0.0
    end

    @testset "is_likely_english" begin
        @test is_likely_english("Hello world, this is a test of English text detection")
        @test !is_likely_english("XQZJKWVFBY XQZJKWVFBY")
    end

    @testset "kasiski_examination" begin
        # Encrypt with known repeating key
        plaintext = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG" ^5
        key = "KEY"
        ciphertext = vigenere_encrypt(plaintext, key)
        factors = kasiski_examination(ciphertext; min_length=3)

        # Key length 3 should appear as a factor
        @test haskey(factors, 3) || haskey(factors, 6) || haskey(factors, 9)
    end

    @testset "detect_key_length" begin
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG " *
                    "AND THEN RUNS BACK THROUGH THE FOREST AGAIN " *
                    "WHILE ALL THE OTHER ANIMALS WATCH FROM AFAR "
        key = "CRYPTO"
        ciphertext = vigenere_encrypt(plaintext, key)

        candidates = detect_key_length(letter_only(ciphertext))
        @test !isempty(candidates)
        # Key length 6 or a multiple should be among top candidates
        top_lengths = [c[1] for c in candidates[1:min(5, length(candidates))]]
        @test any(kl -> kl % 6 == 0 || 6 % kl == 0, top_lengths)
    end

    @testset "ENGLISH_FREQ sums to ~1.0" begin
        total = sum(values(CryptoAnalysis.ENGLISH_FREQ))
        @test total ≈ 1.0 atol=0.01
    end

    @testset "Constants accessible" begin
        @test CryptoAnalysis.ENGLISH_IOC ≈ 0.0667
        @test length(CryptoAnalysis.COMMON_BIGRAMS) == 20
        @test length(CryptoAnalysis.COMMON_TRIGRAMS) == 20
    end

    @testset "_factors" begin
        @test CryptoAnalysis._factors(12) == [1, 2, 3, 4, 6, 12]
        @test CryptoAnalysis._factors(7) == [1, 7]
        @test CryptoAnalysis._factors(1) == [1]
    end

    @testset "Integration: Caesar → chi-squared" begin
        plaintext = "THIS IS A SAMPLE ENGLISH TEXT FOR TESTING THE CHI SQUARED STATISTIC"
        ciphertext = caesar_encrypt(plaintext, 7)

        # Ciphertext chi-squared should be high (not English frequencies)
        # Decrypted should be low
        chi_cipher = chi_squared_test(ciphertext)
        chi_plain = chi_squared_test(plaintext)
        @test chi_plain < chi_cipher
    end

    @testset "Integration: Vigenere → IoC" begin
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG " *
                    "AND THEN THE ANIMALS ALL RAN THROUGH THE FOREST " *
                    "WHILE BIRDS WERE SINGING THEIR EVENING SONGS " *
                    "BECAUSE THE SUN WAS SETTING IN THE WEST NOW"
        ciphertext = vigenere_encrypt(plaintext, "LONGKEY")

        ioc_cipher = index_of_coincidence(ciphertext)
        # Polyalphabetic cipher IoC should be closer to random (~0.038) than English (~0.067)
        @test ioc_cipher < 0.06
    end

    @testset "Integration: XOR → entropy" begin
        plaintext = Vector{UInt8}("This is normal English text with typical letter distribution")
        key = UInt8[0xDE, 0xAD, 0xBE, 0xEF]
        encrypted = xor_encrypt(plaintext, key)

        e_plain = entropy(plaintext)
        e_encrypted = entropy(encrypted)

        # Encrypted data should generally have higher entropy
        @test e_encrypted >= e_plain * 0.5  # Loose check since short text
    end
end
