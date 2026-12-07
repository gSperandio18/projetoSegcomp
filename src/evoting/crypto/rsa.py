"""Módulo 1: Assinaturas Digitais RSA-2048 e Verificação de Identidade.

Especificações e implementação para Identidade de Eleitor, Autenticação de Cédula
e Não Repúdio em Votação Eletrônica.
Atribuído a: Integrante 1 (Dev A)
"""

import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from evoting.config.params import (
    DEFAULT_RSA_KEY_SIZE,
    DEFAULT_RSA_PUBLIC_EXPONENT,
)


def generate_voter_rsa_keypair(
    key_size: int = DEFAULT_RSA_KEY_SIZE,
    public_exponent: int = DEFAULT_RSA_PUBLIC_EXPONENT,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Gera um par de chaves RSA para um eleitor registrado.

    Utiliza geração criptograficamente segura de primos para construir o módulo
    ``n = p * q`` com o tamanho em bits e expoente público especificados.

    Args:
        key_size (int, optional): Tamanho em bits do módulo ``n = p * q`` (padrão ``2048``).
            Precondition: ``isinstance(key_size, int) and key_size >= 2048``.
        public_exponent (int, optional): Expoente público ``e`` (padrão ``65537``).
            Precondition: ``isinstance(public_exponent, int) and public_exponent >= 3``.

    Returns:
        tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]: Tupla contendo a chave privada de assinatura
            e a chave pública de verificação.
            Postcondition: ``isinstance(result, tuple) and len(result) == 2``.
    """
    assert isinstance(key_size, int) and key_size >= 2048, "key_size deve ser um inteiro >= 2048."
    assert isinstance(public_exponent, int) and public_exponent >= 3, "public_exponent deve ser um inteiro >= 3."

    private_key = rsa.generate_private_key(
        public_exponent=public_exponent,
        key_size=key_size,
    )

    public_key = private_key.public_key()
    result = (private_key, public_key)

    assert isinstance(result, tuple) and len(result) == 2, "result deve ser uma tupla com duas chaves."
    return result


def canonicalize_payload(payload: dict[str, Any]) -> bytes:
    """Serializa um dicionário em um fluxo de bytes UTF-8 canônico determinístico.

    Ordena as chaves e usa separadores JSON mínimos para garantir que o hash
    SHA-256 seja idêntico para dicionários equivalentes.

    Args:
        payload (dict[str, Any]): Dicionário arbitrário representando uma cédula ou mensagem.
            Precondition: ``isinstance(payload, dict)``.

    Returns:
        bytes: Sequência de bytes canônica com chaves ordenadas e delimitadores mínimos.
            Postcondition: ``isinstance(result, bytes) and len(result) > 0``.
    """
    assert isinstance(payload, dict), "payload deve ser um dicionário."

    result = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    assert isinstance(result, bytes) and len(result) > 0, "result deve ser bytes não vazios."
    return result


def sign_ballot_payload(
    private_key: rsa.RSAPrivateKey,
    payload: dict[str, Any],
) -> bytes:
    """Assina digitalmente um payload de cédula canonicalizado usando RSA-PSS e SHA-256.

    Aplica preenchimento probabilístico PSS com MGF1-SHA256 e comprimento máximo de salt.

    Args:
        private_key (rsa.RSAPrivateKey): A chave privada de assinatura do eleitor.
            Precondition: ``isinstance(private_key, rsa.RSAPrivateKey)``.
        payload (dict[str, Any]): O conteúdo da cédula (ex.: vetores cifrados de candidatos).
            Precondition: ``isinstance(payload, dict)``.

    Returns:
        bytes: Bytes brutos da assinatura digital.
            Postcondition: ``isinstance(result, bytes) and len(result) > 0``.
    """
    assert isinstance(private_key, rsa.RSAPrivateKey), "private_key deve ser uma RSAPrivateKey."
    assert isinstance(payload, dict), "payload deve ser um dicionário."

    data = canonicalize_payload(payload)

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    assert isinstance(signature, bytes) and len(signature) > 0, "signature deve ser bytes não vazios."
    return signature


def verify_ballot_signature(
    public_key: rsa.RSAPublicKey,
    signature: bytes,
    payload: dict[str, Any],
) -> bool:
    """Verifica uma assinatura digital RSA-PSS em relação a um payload de cédula.

    Canonicaliza o payload e valida a assinatura com a chave pública do eleitor.

    Args:
        public_key (rsa.RSAPublicKey): Chave pública de verificação do eleitor.
            Precondition: ``isinstance(public_key, rsa.RSAPublicKey)``.
        signature (bytes): Assinatura digital em bytes a ser validada.
            Precondition: ``isinstance(signature, bytes)``.
        payload (dict[str, Any]): Payload original da cédula.
            Precondition: ``isinstance(payload, dict)``.

    Returns:
        bool: ``True`` se a assinatura for válida, ``False`` caso contrário.
            Postcondition: ``isinstance(result, bool)``.
    """
    assert isinstance(public_key, rsa.RSAPublicKey), "public_key deve ser uma RSAPublicKey."
    assert isinstance(signature, bytes), "signature deve ser bytes."
    assert isinstance(payload, dict), "payload deve ser um dicionário."

    data = canonicalize_payload(payload)

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        result = True
    except InvalidSignature:
        result = False

    assert isinstance(result, bool), "result deve ser um booleano."
    return result


def check_voter_eligibility_and_unicity(
    voter_id: str,
    registered_voters: set[str],
    cast_voters: set[str],
) -> tuple[bool, str]:
    """Verifica se um eleitor está registrado e ainda não depositou seu voto.

    Checa a pertinência no conjunto de eleitores registrados e a ausência no
    conjunto de eleitores que já votaram.

    Args:
        voter_id (str): Identificador único do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
        registered_voters (set[str]): Conjunto de IDs de eleitores registrados.
            Precondition: ``isinstance(registered_voters, set)``.
        cast_voters (set[str]): Conjunto de IDs de eleitores que já votaram.
            Precondition: ``isinstance(cast_voters, set)``.

    Returns:
        tuple[bool, str]: Tupla ``(elegível, motivo)`` indicando se o eleitor pode votar.
            Postcondition: ``isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], bool)``.
    """
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
    assert isinstance(registered_voters, set), "registered_voters deve ser um conjunto."
    assert isinstance(cast_voters, set), "cast_voters deve ser um conjunto."

    if voter_id not in registered_voters:
        result = (False, "Voter not registered")
    elif voter_id in cast_voters:
        result = (False, "Double voting detected")
    else:
        result = (True, "OK")

    assert isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], bool), (
        "result deve ser uma tupla (bool, str)."
    )
    return result


__all__ = [
    "generate_voter_rsa_keypair",
    "canonicalize_payload",
    "sign_ballot_payload",
    "verify_ballot_signature",
    "check_voter_eligibility_and_unicity",
]
