"""Módulo 4: Recibos de Eleitor Resistentes à Coerção.

Implementação completa dos contêineres de recibo, modelos de verificação,
e emissão/verificação de recibos assinados pelo servidor com RSA-PSS.
Atribuído a: Integrante 4 (Dev D)
"""

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from evoting.bulletin_board import BulletinBlock


@dataclass
class VoterReceipt:
    """Recibo criptográfico entregue ao eleitor após o registro bem-sucedido da cédula.

    Exclui explicitamente o fator de cegamento ``r`` do ElGamal e o voto em texto
    claro ``m``, comprovando apenas que a cédula cifrada foi incluída no livro-razão
    público em ``block_index`` com ``block_hash``.

    Attributes:
        receipt_id (str): Identificador único do recibo.
        block_index (int): Índice do bloco no quadro de avisos.
        voter_id (str): Identificador do eleitor.
        block_hash (str): Hash SHA-256 do bloco registrado.
        server_signature_hex (str): Assinatura RSA-PSS do servidor em hexadecimal.
        issued_at (str): Carimbo de data/hora ISO 8601 UTC da emissão.
    """

    receipt_id: str
    block_index: int
    voter_id: str
    block_hash: str
    server_signature_hex: str
    issued_at: str

    def to_dict(self) -> dict[str, Any]:
        """Converte o recibo para representação em dicionário.

        Returns:
            dict[str, Any]: Dicionário com os campos do recibo.
                Postcondition: ``isinstance(result, dict) and "receipt_id" in result``.
        """
        result = asdict(self)
        assert isinstance(result, dict) and "receipt_id" in result, "result deve ser um dicionário contendo receipt_id."
        return result

    def to_json(self) -> str:
        """Exporta o recibo como string JSON formatada.

        Returns:
            str: JSON formatado do recibo.
                Postcondition: ``isinstance(result, str) and len(result) > 0``.
        """
        result = json.dumps(self.to_dict(), indent=2)
        assert isinstance(result, str) and len(result) > 0, "result deve ser uma string JSON não vazia."
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VoterReceipt":
        """Reconstrói um ``VoterReceipt`` a partir de um dicionário.

        Args:
            data (dict[str, Any]): Dicionário contendo os campos do recibo.
                Precondition: ``isinstance(data, dict) and "receipt_id" in data``.

        Returns:
            VoterReceipt: Instância reconstruída do recibo.
                Postcondition: ``isinstance(result, VoterReceipt)``.
        """
        assert isinstance(data, dict) and "receipt_id" in data, "data deve ser um dicionário contendo receipt_id."
        result = cls(
            receipt_id=str(data["receipt_id"]),
            block_index=int(data["block_index"]),
            voter_id=str(data["voter_id"]),
            block_hash=str(data["block_hash"]),
            server_signature_hex=str(data["server_signature_hex"]),
            issued_at=str(data["issued_at"]),
        )
        assert isinstance(result, VoterReceipt), "result deve ser uma instância de VoterReceipt."
        return result


def _build_receipt_message(block_index: int, block_hash: str, voter_id: str) -> bytes:
    """Constrói bytes de mensagem UTF-8 determinísticos para assinatura/verificação do recibo.

    Args:
        block_index (int): Índice do bloco no quadro de avisos.
            Precondition: ``isinstance(block_index, int) and block_index >= 0``.
        block_hash (str): Hash SHA-256 do bloco.
            Precondition: ``isinstance(block_hash, str) and len(block_hash) > 0``.
        voter_id (str): Identificador do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.

    Returns:
        bytes: Mensagem serializada em UTF-8.
            Postcondition: ``isinstance(result, bytes) and len(result) > 0``.
    """
    assert isinstance(block_index, int) and block_index >= 0, "block_index deve ser um inteiro não negativo."
    assert isinstance(block_hash, str) and len(block_hash) > 0, "block_hash deve ser uma string não vazia."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."

    result = f"{block_index}:{block_hash}:{voter_id}".encode()
    assert isinstance(result, bytes) and len(result) > 0, "result deve ser bytes não vazios."
    return result


def issue_voter_receipt(
    block: BulletinBlock,
    server_private_key: rsa.RSAPrivateKey,
) -> VoterReceipt:
    """Gera um recibo assinado pelo servidor confirmando inclusão no quadro de avisos.

    Assina ``block_index:block_hash:voter_id`` com RSA-PSS/SHA-256 sem incluir
    o fator de cegamento ``r`` ou a escolha do eleitor.

    Args:
        block (BulletinBlock): Bloco recém-registrado no livro-razão.
            Precondition: ``isinstance(block, BulletinBlock)``.
        server_private_key (rsa.RSAPrivateKey): Chave privada RSA de assinatura do servidor.
            Precondition: ``isinstance(server_private_key, rsa.RSAPrivateKey)``.

    Returns:
        VoterReceipt: Recibo assinado contendo índice do bloco, hash e assinatura do servidor.
            Postcondition: ``isinstance(result, VoterReceipt) and result.block_index == block.index``.
    """
    assert isinstance(block, BulletinBlock), "block deve ser um BulletinBlock."
    assert isinstance(server_private_key, rsa.RSAPrivateKey), "server_private_key deve ser uma RSAPrivateKey."

    message = _build_receipt_message(block.index, block.block_hash, block.voter_id)

    signature_bytes = server_private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    result = VoterReceipt(
        receipt_id=f"rcpt_{block.index}_{block.block_hash[:8]}",
        block_index=block.index,
        voter_id=block.voter_id,
        block_hash=block.block_hash,
        server_signature_hex=signature_bytes.hex(),
        issued_at=datetime.now(timezone.utc).isoformat(),
    )
    assert isinstance(result, VoterReceipt) and result.block_index == block.index, (
        "result deve corresponder ao índice do bloco informado."
    )
    return result


def verify_receipt(
    receipt: VoterReceipt,
    server_public_key: rsa.RSAPublicKey,
) -> bool:
    """Verifica se um recibo foi autenticamente assinado pelo servidor eleitoral.

    Args:
        receipt (VoterReceipt): Recibo apresentado para verificação.
            Precondition: ``isinstance(receipt, VoterReceipt)``.
        server_public_key (rsa.RSAPublicKey): Chave pública RSA de verificação do servidor.
            Precondition: ``isinstance(server_public_key, rsa.RSAPublicKey)``.

    Returns:
        bool: ``True`` se a assinatura for válida; ``False`` caso contrário.
            Postcondition: ``isinstance(result, bool)``.
    """
    assert isinstance(receipt, VoterReceipt), "receipt deve ser um VoterReceipt."
    assert isinstance(server_public_key, rsa.RSAPublicKey), "server_public_key deve ser uma RSAPublicKey."

    message = _build_receipt_message(
        receipt.block_index,
        receipt.block_hash,
        receipt.voter_id,
    )

    try:
        signature_bytes = bytes.fromhex(receipt.server_signature_hex)
    except ValueError:
        result = False
        assert isinstance(result, bool), "result deve ser um booleano."
        return result

    try:
        server_public_key.verify(
            signature_bytes,
            message,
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


__all__ = [
    "VoterReceipt",
    "issue_voter_receipt",
    "verify_receipt",
]
