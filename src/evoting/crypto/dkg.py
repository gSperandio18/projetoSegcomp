"""Módulo 3: Geração Distribuída de Chaves (DKG) e Decifragem por Limiar.

Especificações para Síntese da Chave Pública Conjunta Multi-Autoridade,
Cálculo de Parcelas de Decifragem e Recuperação do Total de Votos via Logaritmo Discreto.
"""

import secrets

from evoting.config.params import MAX_DISCRETE_LOG_BOUND, MIN_AUTHORITIES, MODP_2048_G, MODP_2048_P
from evoting.crypto.elgamal import EncryptedVote


def generate_authority_keypair(
    p: int = MODP_2048_P,
    g: int = MODP_2048_G,
) -> tuple[int, int]:
    """Gera uma parcela de chave privada ``x_i`` e pública ``h_i`` para uma autoridade eleitoral.

    A chave privada ``x_i`` é amostrada aleatoriamente em ``[2, p - 2]`` e a
    parcela pública é calculada como ``h_i = g^(x_i) mod p``.

    Args:
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p >= 5``.
        g (int, optional): Gerador do grupo (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int) and 1 < g < p``.

    Returns:
        tuple[int, int]: Tupla ``(private_key_x, public_key_h)`` com ``x_i`` em ``[2, p - 2]``
            e ``h_i = g^(x_i) mod p``.
            Postcondition: ``isinstance(result, tuple) and len(result) == 2 and 2 <= result[0] <= p - 2``.
    """
    assert isinstance(p, int) and p >= 5, "p deve ser um inteiro >= 5."
    assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."

    x_i = secrets.randbelow(p - 3) + 2
    h_i = pow(g, x_i, p)
    result = (x_i, h_i)

    assert isinstance(result, tuple) and len(result) == 2 and 2 <= result[0] <= p - 2, (
        "result deve conter (x_i, h_i) com x_i válido."
    )
    return result


def compute_joint_public_key(
    public_shares: list[int],
    p: int = MODP_2048_P,
) -> int:
    """Sintetiza a chave pública conjunta ``h`` da eleição a partir das parcelas das autoridades.

    Calcula o produto modular ``h = prod(h_i) mod p``, equivalente a ``g^(sum(x_i)) mod p``.

    Args:
        public_shares (list[int]): Lista de parcelas públicas ``[h_1, h_2, ..., h_K]``.
            Precondition: ``isinstance(public_shares, list)``.
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p > 1``.

    Returns:
        int: A chave pública conjunta ``h = prod(h_i) mod p``.
            Postcondition: ``isinstance(result, int) and 0 <= result < p``.

    Raises:
        ValueError: Se forem fornecidas menos que ``MIN_AUTHORITIES`` (3) parcelas.
    """
    assert isinstance(public_shares, list), "public_shares deve ser uma lista."
    assert isinstance(p, int) and p > 1, "p deve ser um inteiro maior que 1."

    # guardrail: número mínimo de autoridades
    if len(public_shares) < MIN_AUTHORITIES:
        raise ValueError("Número insuficiente de chaves de autoridade")

    # cálculo da chave pública conjunta; prod(h_i) mod p =  g^(soma(x_i)) mod p
    h = 1
    for key_share in public_shares:
        h = (h * key_share) % p

    assert isinstance(h, int) and 0 <= h < p, "h deve estar no intervalo [0, p - 1]."
    return h


def compute_partial_decryption_share(
    tally_cipher: EncryptedVote,
    private_key_x: int,
    p: int = MODP_2048_P,
) -> int:
    """Calcula a parcela de decifragem parcial ``D_i`` de uma autoridade para o texto cifrado agregado.

    Computa ``D_i = (C1_total)^(x_i) mod p`` apenas para o resultado agregado final.

    Args:
        tally_cipher (EncryptedVote): Texto cifrado agregado homomorficamente ``(C1_total, C2_total)``.
            Precondition: ``isinstance(tally_cipher, EncryptedVote)``.
        private_key_x (int): Parcela da chave privada ``x_i`` da autoridade individual.
            Precondition: ``isinstance(private_key_x, int) and private_key_x > 0``.
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p > 1``.

    Returns:
        int: A parcela de decifragem parcial ``D_i = (C1_total)^(x_i) mod p``.
            Postcondition: ``isinstance(result, int) and 0 <= result < p``.
    """
    assert isinstance(tally_cipher, EncryptedVote), "tally_cipher deve ser um EncryptedVote."
    assert isinstance(private_key_x, int) and private_key_x > 0, "private_key_x deve ser um inteiro positivo."
    assert isinstance(p, int) and p > 1, "p deve ser um inteiro maior que 1."

    # raiz primitiva elevada a (bliding factor R + chave privada de autoridade)
    d_i = pow(tally_cipher.c1, private_key_x, p)

    assert isinstance(d_i, int) and 0 <= d_i < p, "d_i deve estar no intervalo [0, p - 1]."
    return d_i


def combine_decryption_shares_and_recover(
    tally_cipher: EncryptedVote,
    shares: list[int],
    p: int = MODP_2048_P,
    g: int = MODP_2048_G,
    max_expected_votes: int = MAX_DISCRETE_LOG_BOUND,
) -> int:
    """Combina parcelas de decifragem parcial, cancela o cegamento e recupera o total de votos.

    Multiplica as parcelas ``D_i``, calcula o inverso modular para obter ``g^M mod p``
    e executa busca limitada do logaritmo discreto ``M`` em ``[0, max_expected_votes]``.

    Args:
        tally_cipher (EncryptedVote): Texto cifrado agregado da apuração ``(C1_total, C2_total)``.
            Precondition: ``isinstance(tally_cipher, EncryptedVote)``.
        shares (list[int]): Conjunto de parcelas parciais ``[D_1, D_2, ..., D_K]`` de todas as autoridades.
            Precondition: ``isinstance(shares, list)``.
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p > 1``.
        g (int, optional): Gerador do grupo (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int) and 1 < g < p``.
        max_expected_votes (int, optional): Limite superior de busca para ``M`` (padrão ``MAX_DISCRETE_LOG_BOUND``).
            Precondition: ``isinstance(max_expected_votes, int) and max_expected_votes >= 0``.

    Returns:
        int: Contagem total de votos decifrada ``M``.
            Postcondition: ``isinstance(result, int) and 0 <= result <= max_expected_votes``.

    Raises:
        ValueError: Se houver menos de ``MIN_AUTHORITIES`` parcelas ou se o logaritmo
            discreto não for encontrado dentro do intervalo limitado.
    """
    assert isinstance(tally_cipher, EncryptedVote), "tally_cipher deve ser um EncryptedVote."
    assert isinstance(shares, list), "shares deve ser uma lista."
    assert isinstance(p, int) and p > 1, "p deve ser um inteiro maior que 1."
    assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."
    assert isinstance(max_expected_votes, int) and max_expected_votes >= 0, (
        "max_expected_votes deve ser um inteiro não negativo."
    )

    # guardrail: número mínimo de autoridades
    if len(shares) < MIN_AUTHORITIES:
        raise ValueError("Número insuficiente de chaves de autoridade")

    # cálculo do produto homomórfico
    d_product = compute_joint_public_key(shares, p)
    d_inv = pow(d_product, -1, p)

    target_gm = (tally_cipher.c2 * d_inv) % p

    # busca da potência de g usada na criptografia
    current_val = 1
    for m in range(max_expected_votes + 1):
        if current_val == target_gm:
            assert isinstance(m, int) and 0 <= m <= max_expected_votes, (
                "m deve estar no intervalo [0, max_expected_votes]."
            )
            return m

        current_val = (current_val * g) % p

    raise ValueError("Recuperação por logaritmo discreto falhou")


__all__ = [
    "generate_authority_keypair",
    "compute_joint_public_key",
    "compute_partial_decryption_share",
    "combine_decryption_shares_and_recover",
]
