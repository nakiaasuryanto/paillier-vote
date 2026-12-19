"""
Module untuk menampilkan langkah-langkah perhitungan Paillier secara detail.

Mengikuti spesifikasi di langkah.md:
- Algoritma Euclidean untuk gcd
- Algoritma Euclidean diperluas untuk invers modular
- CRT untuk perpangkatan modular
- Ekspansi binomial untuk (1+n)^m mod n²

Semua langkah dicatat untuk verifikasi dan dokumentasi skripsi.
"""

from typing import List, Dict, Any, Tuple


def euclidean_gcd_steps(a: int, b: int) -> Dict[str, Any]:
    """
    Algoritma Euclidean dengan langkah-langkah tercatat.

    Mengembalikan dict dengan:
    - steps: list of (a, b, q, r) untuk setiap iterasi
    - result: gcd(a, b)
    """
    original_a, original_b = a, b
    steps = []

    while b != 0:
        q = a // b
        r = a % b
        steps.append({
            'a': a,
            'b': b,
            'q': q,
            'r': r,
            'equation': f"{a} = {q} × {b} + {r}"
        })
        a, b = b, r

    return {
        'input': {'a': original_a, 'b': original_b},
        'steps': steps,
        'result': a
    }


def extended_euclidean_steps(m: int, a: int) -> Dict[str, Any]:
    """
    Algoritma Euclidean diperluas untuk mencari a^-1 mod m.

    Mengembalikan dict dengan tabel lengkap:
    - steps: list of {q, r, x, y, a, b, x2, x1, y2, y1}
    - result: invers jika gcd=1, atau None jika tidak ada
    """
    original_m, original_a = m, a

    # Inisialisasi
    old_r, r = m, a
    old_s, s = 1, 0
    old_t, t = 0, 1

    steps = []
    iteration = 0

    # Catat kondisi awal
    steps.append({
        'iteration': iteration,
        'q': '-',
        'r': '-',
        'x': '-',
        'y': '-',
        'a': old_r,
        'b': r,
        'x2': old_s,
        'x1': s,
        'y2': old_t,
        'y1': t,
        'note': 'Inisialisasi'
    })

    while r != 0:
        iteration += 1
        q = old_r // r
        new_r = old_r - q * r
        new_s = old_s - q * s
        new_t = old_t - q * t

        steps.append({
            'iteration': iteration,
            'q': q,
            'r': new_r,
            'x': new_s,
            'y': new_t,
            'a': r,
            'b': new_r,
            'x2': s,
            'x1': new_s,
            'y2': t,
            'y1': new_t,
            'note': f"q = ⌊{old_r}/{r}⌋ = {q}"
        })

        old_r, r = r, new_r
        old_s, s = s, new_s
        old_t, t = t, new_t

    gcd_result = old_r
    inverse = old_t % original_m if gcd_result == 1 else None

    return {
        'input': {'m': original_m, 'a': original_a},
        'steps': steps,
        'gcd': gcd_result,
        'inverse': inverse,
        'verification': f"{original_a} × {inverse} ≡ {(original_a * inverse) % original_m} (mod {original_m})" if inverse else "Invers tidak ada"
    }


def binomial_expansion_mod_n2(base_is_g: bool, exponent: int, n: int) -> Dict[str, Any]:
    """
    Ekspansi binomial untuk (1+n)^m mod n².

    Karena (1+n)^m = 1 + mn + C(m,2)n² + ..., dan semua suku setelah
    suku kedua memuat n², maka (1+n)^m ≡ 1 + mn (mod n²).
    """
    n2 = n * n
    result = (1 + exponent * n) % n2

    return {
        'base': f"g = n + 1 = {n + 1}",
        'exponent': exponent,
        'n': n,
        'n2': n2,
        'expansion': f"(1+n)^{exponent} = 1 + {exponent}×n + C({exponent},2)×n² + ...",
        'simplification': f"≡ 1 + {exponent}×{n} (mod n²)",
        'calculation': f"= 1 + {exponent * n} = {1 + exponent * n}",
        'result': result if result != 1 + exponent * n else 1 + exponent * n
    }


def euler_phi_prime_square(p: int) -> Dict[str, Any]:
    """
    Fungsi Euler φ untuk kuadrat bilangan prima.
    φ(p²) = p² (1 - 1/p) = p(p-1)
    """
    phi = p * (p - 1)
    return {
        'p': p,
        'p2': p * p,
        'formula': f"φ({p}²) = {p}² × (1 - 1/{p}) = {p} × ({p}-1) = {p} × {p-1}",
        'result': phi
    }


def power_reduction_euler(exponent: int, phi: int) -> Dict[str, Any]:
    """
    Reduksi pangkat menggunakan teorema Euler.
    a^e ≡ a^(e mod φ(m)) (mod m) jika gcd(a, m) = 1
    """
    reduced = exponent % phi
    was_reduced = reduced < exponent

    return {
        'original_exponent': exponent,
        'phi': phi,
        'reduced_exponent': reduced,
        'was_reduced': was_reduced,
        'explanation': f"e mod φ = {exponent} mod {phi} = {reduced}" if was_reduced else f"e = {exponent} < φ = {phi}, tidak direduksi"
    }


def square_and_multiply_steps(base: int, exponent: int, modulus: int) -> Dict[str, Any]:
    """
    Perpangkatan modular dengan metode square-and-multiply.
    """
    original_base = base
    original_exp = exponent

    result = 1
    base = base % modulus
    steps = []
    bit_position = 0

    while exponent > 0:
        bit = exponent & 1
        step = {
            'bit_position': bit_position,
            'exponent_binary_lsb': bin(original_exp)[2:][::-1][bit_position] if bit_position < len(bin(original_exp)[2:]) else '0',
            'bit_value': bit,
            'base_before': base,
            'result_before': result,
        }

        if bit == 1:
            result = (result * base) % modulus
            step['action'] = f"Bit = 1: result = result × base mod m = {step['result_before']} × {base} mod {modulus}"
        else:
            step['action'] = "Bit = 0: result tidak berubah"

        step['result_after'] = result
        base = (base * base) % modulus
        step['base_after'] = base

        steps.append(step)
        exponent >>= 1
        bit_position += 1

    return {
        'base': original_base,
        'exponent': original_exp,
        'exponent_binary': bin(original_exp)[2:],
        'modulus': modulus,
        'steps': steps,
        'result': result
    }


def crt_combine_steps(a: int, p2: int, b: int, q2: int) -> Dict[str, Any]:
    """
    Chinese Remainder Theorem untuk menggabungkan:
    x ≡ a (mod p²)
    x ≡ b (mod q²)

    Langkah:
    1. x = b + q²·k
    2. b + q²·k ≡ a (mod p²) → k ≡ (a-b)·(q²)^-1 (mod p²)
    3. Hitung (q²)^-1 mod p² dengan extended Euclidean
    4. x = b + q²·k
    """
    n2 = p2 * q2

    # Hitung (q²)^-1 mod p²
    inv_steps = extended_euclidean_steps(p2, q2 % p2)
    q2_inv = inv_steps['inverse']

    # k = (a - b) · (q²)^-1 mod p²
    diff = (a - b) % p2
    k = (diff * q2_inv) % p2

    # x = b + q²·k
    x = (b + q2 * k) % n2

    return {
        'congruences': [
            f"x ≡ {a} (mod {p2})",
            f"x ≡ {b} (mod {q2})"
        ],
        'step1': f"Tulis x = {b} + {q2}·k",
        'step2_substitution': f"{b} + {q2}·k ≡ {a} (mod {p2})",
        'step2_simplify': f"k ≡ ({a} - {b}) · ({q2})⁻¹ (mod {p2})",
        'inverse_calculation': inv_steps,
        'q2_inverse_mod_p2': q2_inv,
        'diff': diff,
        'k': k,
        'final_calculation': f"x = {b} + {q2} × {k} = {b + q2 * k}",
        'result': x,
        'verification': {
            'mod_p2': f"x mod {p2} = {x % p2} (should be {a % p2})",
            'mod_q2': f"x mod {q2} = {x % q2} (should be {b % q2})"
        }
    }


def power_mod_n2_with_crt(a: int, e: int, p: int, q: int) -> Dict[str, Any]:
    """
    Perpangkatan a^e mod n² menggunakan CRT + teorema Euler.

    Langkah (dari langkah.md):
    1. Pecah: a_p = a mod p², a_q = a mod q²
    2. Reduksi pangkat: e_p = e mod φ(p²), e_q = e mod φ(q²)
    3. Hitung: A = a_p^e_p mod p², B = a_q^e_q mod q²
    4. Gabungkan dengan CRT
    """
    n = p * q
    n2 = n * n
    p2 = p * p
    q2 = q * q

    # 1. Pecah
    a_p = a % p2
    a_q = a % q2

    # 2. φ dan reduksi pangkat
    phi_p2 = euler_phi_prime_square(p)
    phi_q2 = euler_phi_prime_square(q)

    reduction_p = power_reduction_euler(e, phi_p2['result'])
    reduction_q = power_reduction_euler(e, phi_q2['result'])

    e_p = reduction_p['reduced_exponent']
    e_q = reduction_q['reduced_exponent']

    # 3. Hitung perpangkatan
    # Untuk key size besar, kita pakai pow() langsung tapi catat langkahnya
    A = pow(a_p, e_p, p2)
    B = pow(a_q, e_q, q2)

    # 4. CRT
    crt = crt_combine_steps(A, p2, B, q2)

    result = crt['result']

    # Verifikasi
    direct_result = pow(a, e, n2)

    return {
        'input': {'a': a, 'e': e, 'n': n, 'n2': n2},
        'step1_split': {
            'a_mod_p2': a_p,
            'a_mod_q2': a_q
        },
        'step2_euler_phi': {
            'phi_p2': phi_p2,
            'phi_q2': phi_q2
        },
        'step2_reduction': {
            'reduction_mod_p2': reduction_p,
            'reduction_mod_q2': reduction_q
        },
        'step3_power': {
            'A': f"a_p^e_p mod p² = {a_p}^{e_p} mod {p2} = {A}",
            'B': f"a_q^e_q mod q² = {a_q}^{e_q} mod {q2} = {B}",
            'A_value': A,
            'B_value': B
        },
        'step4_crt': crt,
        'result': result,
        'verification': {
            'direct_calculation': direct_result,
            'match': result == direct_result
        }
    }


def keygen_steps(p: int, q: int) -> Dict[str, Any]:
    """
    Langkah pembangkitan kunci lengkap sesuai langkah.md bagian 1.
    """
    n = p * q
    n2 = n * n
    g = n + 1  # g = 1 + n

    # Langkah 2: cek gcd(pq, (p-1)(q-1)) = 1
    pq = p * q
    phi_product = (p - 1) * (q - 1)
    gcd_check = euclidean_gcd_steps(pq, phi_product)

    # Langkah 4: λ = lcm(p-1, q-1)
    gcd_p1_q1 = euclidean_gcd_steps(p - 1, q - 1)
    lam = (p - 1) * (q - 1) // gcd_p1_q1['result']

    # Langkah 5: g^λ mod n² dengan ekspansi binomial
    # Karena g = 1 + n, maka g^λ mod n² = 1 + λn
    g_lambda = binomial_expansion_mod_n2(True, lam, n)
    L_g_lambda = lam  # L(1 + λn) = λ

    # Cek gcd(L(g^λ mod n²), n) = gcd(λ, n) = 1
    gcd_lambda_n = euclidean_gcd_steps(lam, n)

    # Langkah 6: μ = λ^-1 mod n
    mu_calculation = extended_euclidean_steps(n, lam % n)
    mu = mu_calculation['inverse']

    return {
        'input': {'p': p, 'q': q},
        'step1_primes': {
            'p': p,
            'q': q,
            'note': 'Dua bilangan prima berbeda'
        },
        'step2_gcd_check': {
            'pq': pq,
            'phi_product': phi_product,
            'gcd_calculation': gcd_check,
            'satisfied': gcd_check['result'] == 1
        },
        'step3_modulus': {
            'n': n,
            'n2': n2,
            'formula': f"n = p × q = {p} × {q} = {n}"
        },
        'step4_lambda': {
            'p_minus_1': p - 1,
            'q_minus_1': q - 1,
            'gcd_calculation': gcd_p1_q1,
            'lambda': lam,
            'formula': f"λ = lcm({p-1}, {q-1}) = ({p-1} × {q-1}) / gcd({p-1}, {q-1}) = {(p-1)*(q-1)} / {gcd_p1_q1['result']} = {lam}"
        },
        'step5_g_verification': {
            'g': g,
            'g_formula': f"g = n + 1 = {n} + 1 = {g}",
            'g_lambda_mod_n2': g_lambda,
            'L_value': L_g_lambda,
            'gcd_L_n': gcd_lambda_n,
            'condition_satisfied': gcd_lambda_n['result'] == 1
        },
        'step6_mu': {
            'mu_calculation': mu_calculation,
            'mu': mu,
            'formula': f"μ = λ⁻¹ mod n = {lam}⁻¹ mod {n} = {mu}"
        },
        'result': {
            'public_key': {'n': n, 'g': g},
            'private_key': {'lambda': lam, 'mu': mu}
        }
    }


def encrypt_vote_steps(vote_index: int, num_candidates: int,
                       r_values: List[int], p: int, q: int) -> Dict[str, Any]:
    """
    Langkah enkripsi suara sesuai langkah.md bagian 2.

    vote_index: indeks kandidat yang dipilih (0-indexed)
    num_candidates: jumlah kandidat
    r_values: list nilai r untuk setiap komponen
    """
    n = p * q
    n2 = n * n
    g = n + 1

    # Vektor one-hot
    one_hot = [1 if i == vote_index else 0 for i in range(num_candidates)]

    ciphertexts = []
    encryption_details = []

    for j in range(num_candidates):
        v_j = one_hot[j]
        r_j = r_values[j]

        # Langkah 2.2: cek r ∈ Z*_n
        gcd_r_n = euclidean_gcd_steps(n, r_j)

        # Langkah 2.3: g^v mod n²
        if v_j == 0:
            g_v = 1
            g_v_explanation = "g^0 = 1"
        else:
            g_v = (1 + n) % n2  # g^1 = g = 1 + n
            g_v_explanation = f"g^1 = g = 1 + n = {g_v}"

        # Langkah 2.4: r^n mod n² dengan CRT
        r_n_steps = power_mod_n2_with_crt(r_j, n, p, q)
        r_n = r_n_steps['result']

        # Langkah 2.5: c = g^v · r^n mod n²
        c_j = (g_v * r_n) % n2

        encryption_details.append({
            'component': j + 1,
            'v_j': v_j,
            'r_j': r_j,
            'gcd_r_n': gcd_r_n,
            'r_in_Zn_star': gcd_r_n['result'] == 1,
            'g_v_mod_n2': {
                'value': g_v,
                'explanation': g_v_explanation
            },
            'r_n_mod_n2': r_n_steps,
            'ciphertext': {
                'formula': f"c = g^v × r^n mod n² = {g_v} × {r_n} mod {n2}",
                'value': c_j
            }
        })
        ciphertexts.append(c_j)

    return {
        'vote_index': vote_index,
        'one_hot_vector': one_hot,
        'encryption_details': encryption_details,
        'ciphertext_vector': ciphertexts
    }


def tally_steps(all_ciphertexts: List[List[int]], n2: int) -> Dict[str, Any]:
    """
    Langkah penjumlahan homomorfik sesuai langkah.md bagian 3.

    all_ciphertexts: list of ciphertext vectors (one per voter)
    """
    num_voters = len(all_ciphertexts)
    num_candidates = len(all_ciphertexts[0]) if all_ciphertexts else 0

    tally_details = []
    final_tallies = []

    for j in range(num_candidates):
        T_j = 1
        steps = []

        for i in range(num_voters):
            c_ij = all_ciphertexts[i][j]
            T_prev = T_j
            T_j = (T_j * c_ij) % n2

            steps.append({
                'voter': i + 1,
                'c_ij': c_ij,
                'T_prev': T_prev,
                'calculation': f"T = {T_prev} × {c_ij} mod n²",
                'T_after': T_j
            })

        tally_details.append({
            'candidate': j + 1,
            'steps': steps,
            'final_T': T_j
        })
        final_tallies.append(T_j)

    return {
        'num_voters': num_voters,
        'num_candidates': num_candidates,
        'tally_per_candidate': tally_details,
        'final_encrypted_tallies': final_tallies,
        'note': 'Hasil masih terenkripsi - tidak memakai private key'
    }


def decrypt_tally_steps(encrypted_tallies: List[int],
                        lam: int, mu: int, p: int, q: int) -> Dict[str, Any]:
    """
    Langkah dekripsi sesuai langkah.md bagian 4.
    """
    n = p * q
    n2 = n * n

    decryption_details = []
    plaintext_results = []

    for j, T_j in enumerate(encrypted_tallies):
        # Langkah 1: u_j = T_j^λ mod n² dengan CRT
        u_steps = power_mod_n2_with_crt(T_j, lam, p, q)
        u_j = u_steps['result']

        # Langkah 2: L(u_j) = (u_j - 1) / n
        L_u = (u_j - 1) // n
        division_check = (u_j - 1) % n == 0

        # Langkah 3: m_j = L(u_j) · μ mod n
        m_j = (L_u * mu) % n

        decryption_details.append({
            'candidate': j + 1,
            'T_j': T_j,
            'step1_power': {
                'calculation': u_steps,
                'u_j': u_j
            },
            'step2_L_function': {
                'formula': f"L(u) = (u - 1) / n = ({u_j} - 1) / {n}",
                'u_minus_1': u_j - 1,
                'division_exact': division_check,
                'L_value': L_u
            },
            'step3_plaintext': {
                'formula': f"m = L(u) × μ mod n = {L_u} × {mu} mod {n}",
                'product': L_u * mu,
                'result': m_j
            }
        })
        plaintext_results.append(m_j)

    # Verifikasi: jumlah suara = jumlah pemilih
    total_votes = sum(plaintext_results)

    return {
        'decryption_per_candidate': decryption_details,
        'results': plaintext_results,
        'verification': {
            'total_votes': total_votes,
            'note': f'Total suara = {total_votes}'
        }
    }


def full_simulation_steps(p: int, q: int,
                          choices: List[int],
                          r_values: List[List[int]]) -> Dict[str, Any]:
    """
    Simulasi lengkap dengan semua langkah perhitungan.

    choices: list of candidate indices (1-indexed) for each voter
    r_values: list of r value lists for each voter
    """
    num_voters = len(choices)
    num_candidates = max(choices) if choices else 3

    # 1. Pembangkitan kunci
    keygen = keygen_steps(p, q)
    n = keygen['result']['public_key']['n']
    n2 = n * n
    lam = keygen['result']['private_key']['lambda']
    mu = keygen['result']['private_key']['mu']

    # 2. Enkripsi suara
    all_ciphertexts = []
    encryption_all = []

    for i in range(num_voters):
        vote_idx = choices[i] - 1  # Convert to 0-indexed
        enc_steps = encrypt_vote_steps(vote_idx, num_candidates, r_values[i], p, q)
        encryption_all.append({
            'voter': i + 1,
            'choice': choices[i],
            'details': enc_steps
        })
        all_ciphertexts.append(enc_steps['ciphertext_vector'])

    # 3. Penjumlahan homomorfik
    tally = tally_steps(all_ciphertexts, n2)

    # 4. Dekripsi
    decryption = decrypt_tally_steps(tally['final_encrypted_tallies'], lam, mu, p, q)

    # Ground truth
    ground_truth = [choices.count(j + 1) for j in range(num_candidates)]

    return {
        'parameters': {
            'p': p,
            'q': q,
            'num_voters': num_voters,
            'num_candidates': num_candidates
        },
        'step1_keygen': keygen,
        'step2_encryption': encryption_all,
        'step3_tally': tally,
        'step4_decryption': decryption,
        'summary': {
            'results': decryption['results'],
            'ground_truth': ground_truth,
            'verified': decryption['results'] == ground_truth
        }
    }
