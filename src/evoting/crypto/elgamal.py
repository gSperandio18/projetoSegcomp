"""Módulo 2: Criptografia Homomórfica ElGamal Exponencial.

Fornece estrutura de voto cifrado, geração de fator de cegamento aleatório,
cifragem de voto binário e multiplicação homomórfica de textos cifrados.
"""

import secrets
from dataclasses import dataclass

from evoting.config.params import MODP_2048_G, MODP_2048_P


@dataclass(frozen=True)
class EncryptedVote:
    """Representa um voto cifrado em ElGamal Exponencial ``(c1, c2)``.

    Attributes:
        c1 (int): Primeira componente do texto cifrado ``g^r mod p``.
        c2 (int): Segunda componente do texto cifrado ``g^m * h^r mod p``.
    """

    c1: int
    c2: int

    def to_dict(self) -> dict[str, int]:
        """Serializa o voto cifrado para um dicionário JSON-compatível.

        Returns:
            dict[str, int]: Dicionário com as chaves ``c1`` e ``c2``.
                Postcondition: ``isinstance(result, dict) and "c1" in result and "c2" in result``.
        """
        result = {"c1": self.c1, "c2": self.c2}
        assert isinstance(result, dict) and "c1" in result and "c2" in result, "result deve conter as chaves c1 e c2."
        return result

    @classmethod
    def from_dict(cls, data: dict[str, int]) -> "EncryptedVote":
        """Reconstrói um ``EncryptedVote`` a partir de um dicionário.

        Args:
            data (dict[str, int]): Dicionário contendo as chaves ``c1`` e ``c2``.
                Precondition: ``isinstance(data, dict) and "c1" in data and "c2" in data``.

        Returns:
            EncryptedVote: Instância reconstruída com valores inteiros.
                Postcondition: ``isinstance(result, EncryptedVote)``.
        """
        assert isinstance(data, dict) and "c1" in data and "c2" in data, "data deve ser um dicionário contendo c1 e c2."
        result = cls(c1=int(data["c1"]), c2=int(data["c2"]))
        assert isinstance(result, EncryptedVote), "result deve ser uma instância de EncryptedVote."
        return result


def sample_random_blinding_factor(p: int) -> int:
    """Amostra um fator de cegamento aleatório criptograficamente seguro em ``[2, p - 2]``.

    Args:
        p (int): O módulo primo ``p``.
            Precondition: ``isinstance(p, int)``.

    Returns:
        int: Fator de cegamento aleatório ``r`` em ``[2, p - 2]``.
            Postcondition: ``isinstance(result, int) and 2 <= result <= p - 2``.

    Raises:
        ValueError: Se ``p < 5``.
    """
    assert isinstance(p, int), "p deve ser um inteiro."

    if p < 5:
        raise ValueError("p deve ser pelo menos 5")

    r = secrets.randbelow(p - 3) + 2
    assert isinstance(r, int) and 2 <= r <= p - 2, "r deve estar no intervalo [2, p - 2]."
    return r


def encrypt_vote(
    vote_bit: int,
    joint_public_key_h: int,
    p: int = MODP_2048_P,
    g: int = MODP_2048_G,
    blinding_factor_r: int | None = None,
) -> EncryptedVote:
    """Cifra um bit de voto (0 ou 1) usando ElGamal Exponencial.

    Calcula ``c1 = g^r mod p`` e ``c2 = g^vote_bit * h^r mod p``.

    Args:
        vote_bit (int): Bit do voto (``0`` ou ``1``).
            Precondition: ``isinstance(vote_bit, int)``.
        joint_public_key_h (int): Chave pública conjunta ``h`` da eleição.
            Precondition: ``isinstance(joint_public_key_h, int)``.
        p (int, optional): Módulo primo ``p`` (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int)``.
        g (int, optional): Gerador do grupo ``g`` (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int)``.
        blinding_factor_r (int | None, optional): Fator de cegamento opcional para testes.
            Precondition: ``blinding_factor_r is None or isinstance(blinding_factor_r, int)``.

    Returns:
        EncryptedVote: Texto cifrado ElGamal ``(c1, c2)``.
            Postcondition: ``isinstance(result, EncryptedVote) and 0 <= result.c1 < p and 0 <= result.c2 < p``.

    Raises:
        ValueError: Se ``vote_bit`` não for ``0`` ou ``1``, ou se os parâmetros ``p``, ``g``,
            ``joint_public_key_h`` ou ``blinding_factor_r`` forem inválidos.
    """
    assert isinstance(vote_bit, int), "vote_bit deve ser um inteiro."
    assert isinstance(joint_public_key_h, int), "joint_public_key_h deve ser um inteiro."
    assert isinstance(p, int), "p deve ser um inteiro."
    assert isinstance(g, int), "g deve ser um inteiro."
    assert blinding_factor_r is None or isinstance(blinding_factor_r, int), (
        "blinding_factor_r deve ser None ou um inteiro."
    )

    if type(vote_bit) is not int or vote_bit not in (0, 1):
        raise ValueError("Vote must be 0 or 1")

    if type(p) is not int or p < 5:
        raise ValueError("Módulo p inválido")
    if type(g) is not int or not (1 < g < p):
        raise ValueError("Gerador g inválido")
    if type(joint_public_key_h) is not int or not (1 < joint_public_key_h < p):
        raise ValueError("Chave pública h inválida")

    if blinding_factor_r is None:
        r = sample_random_blinding_factor(p)
    else:
        r = blinding_factor_r

    if type(r) is not int or not (2 <= r <= p - 2):
        raise ValueError("Fator de cegamento r inválido")

    c1 = pow(g, r, p)
    gm = pow(g, vote_bit, p)
    hr = pow(joint_public_key_h, r, p)
    c2 = (gm * hr) % p

    result = EncryptedVote(c1=c1, c2=c2)
    assert isinstance(result, EncryptedVote) and 0 <= result.c1 < p and 0 <= result.c2 < p, (
        "result deve ser um EncryptedVote válido no grupo mod p."
    )
    return result


def homomorphic_multiply_ciphertexts(
    ciphers: list[EncryptedVote],
    p: int = MODP_2048_P,
) -> EncryptedVote:
    """Multiplica homomorficamente uma lista de textos cifrados ElGamal módulo ``p``.

    Computa o produto componente a componente ``(prod(c1_i) mod p, prod(c2_i) mod p)``,
    resultando na cifra da soma dos votos individuais.

    Args:
        ciphers (list[EncryptedVote]): Lista de votos cifrados a agregar.
            Precondition: ``isinstance(ciphers, list)``.
        p (int, optional): Módulo primo ``p`` (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p > 1``.

    Returns:
        EncryptedVote: Texto cifrado agregado da soma dos votos.
            Postcondition: ``isinstance(result, EncryptedVote) and 0 <= result.c1 < p and 0 <= result.c2 < p``.
    """
    assert isinstance(ciphers, list), "ciphers deve ser uma lista."
    assert isinstance(p, int) and p > 1, "p deve ser um inteiro maior que 1."

    prod_c1 = 1
    prod_c2 = 1

    for c in ciphers:
        prod_c1 = (prod_c1 * c.c1) % p
        prod_c2 = (prod_c2 * c.c2) % p

    result = EncryptedVote(c1=prod_c1, c2=prod_c2)
    assert isinstance(result, EncryptedVote) and 0 <= result.c1 < p and 0 <= result.c2 < p, (
        "result deve ser um EncryptedVote válido no grupo mod p."
    )
    return result


__all__ = [
    "EncryptedVote",
    "sample_random_blinding_factor",
    "encrypt_vote",
    "homomorphic_multiply_ciphertexts",
]
