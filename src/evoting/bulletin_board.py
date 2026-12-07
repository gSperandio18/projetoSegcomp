"""Módulo 4: Quadro de Avisos Público Verificável Somente de Anexação.

Implementação completa das estruturas de dados do livro-razão, configuração do
bloco Gênesis, ganchos de persistência em banco e verificação de encadeamento SHA-256.
Atribuído a: Integrante 4 (Dev D)
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from evoting.config.params import GENESIS_PREVIOUS_HASH
from evoting.crypto.rsa import canonicalize_payload
from evoting.storage.database import get_db_session, save_bulletin_block


@dataclass
class BulletinBlock:
    """Bloco imutável registrado no livro-razão público do quadro de avisos.

    Attributes:
        index (int): Posição indexada a partir de zero na cadeia (0 = Gênesis).
        previous_hash (str): Hash SHA-256 em hexadecimal do bloco ``index - 1``.
        block_hash (str): Hash SHA-256 em hexadecimal deste bloco.
        voter_id (str): Identificador do eleitor autor da cédula (ou ``SYSTEM_GENESIS``).
        ballot_data (dict[str, Any]): Payload dos textos cifrados dos candidatos.
        voter_signature_hex (str): Assinatura digital RSA do eleitor em hexadecimal.
        timestamp (str): Carimbo de data/hora ISO 8601 UTC da criação do bloco.
    """

    index: int
    previous_hash: str
    block_hash: str
    voter_id: str
    ballot_data: dict[str, Any]
    voter_signature_hex: str
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        """Converte o bloco para formato de dicionário.

        Returns:
            dict[str, Any]: Dicionário com todos os campos do bloco.
                Postcondition: ``isinstance(result, dict) and "block_hash" in result``.
        """
        result = asdict(self)
        assert isinstance(result, dict) and "block_hash" in result, "result deve ser um dicionário contendo block_hash."
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BulletinBlock":
        """Desserializa um ``BulletinBlock`` a partir de um dicionário.

        Args:
            data (dict[str, Any]): Dicionário contendo os campos do bloco.
                Precondition: ``isinstance(data, dict) and "index" in data and "block_hash" in data``.

        Returns:
            BulletinBlock: Instância reconstruída do bloco.
                Postcondition: ``isinstance(result, BulletinBlock)``.
        """
        assert isinstance(data, dict) and "index" in data and "block_hash" in data, (
            "data deve ser um dicionário contendo index e block_hash."
        )
        result = cls(
            index=int(data["index"]),
            previous_hash=str(data["previous_hash"]),
            block_hash=str(data["block_hash"]),
            voter_id=str(data["voter_id"]),
            ballot_data=dict(data["ballot_data"]),
            voter_signature_hex=str(data["voter_signature_hex"]),
            timestamp=str(data["timestamp"]),
        )
        assert isinstance(result, BulletinBlock), "result deve ser uma instância de BulletinBlock."
        return result


def compute_block_hash(
    previous_hash: str,
    index: int,
    voter_id: str,
    ballot_data: dict[str, Any],
    voter_signature_hex: str,
    timestamp: str,
) -> str:
    """Calcula o hash de integridade SHA-256 para um bloco do quadro de avisos.

    Forma uma cadeia criptográfica na qual qualquer alteração em um bloco ``k``
    invalida seu hash e todos os hashes subsequentes.

    Args:
        previous_hash (str): Hash do bloco anterior (``H_{k-1}``).
            Precondition: ``isinstance(previous_hash, str) and len(previous_hash) > 0``.
        index (int): Índice do bloco ``k``.
            Precondition: ``isinstance(index, int) and index >= 0``.
        voter_id (str): Identificador do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
        ballot_data (dict[str, Any]): Dicionário da cédula cifrada.
            Precondition: ``isinstance(ballot_data, dict)``.
        voter_signature_hex (str): Assinatura em hexadecimal.
            Precondition: ``isinstance(voter_signature_hex, str)``.
        timestamp (str): String de carimbo de data/hora.
            Precondition: ``isinstance(timestamp, str) and len(timestamp) > 0``.

    Returns:
        str: Resumo SHA-256 em hexadecimal ``H_k``.
            Postcondition: ``isinstance(result, str) and len(result) == 64``.
    """
    assert isinstance(previous_hash, str) and len(previous_hash) > 0, "previous_hash deve ser uma string não vazia."
    assert isinstance(index, int) and index >= 0, "index deve ser um inteiro não negativo."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
    assert isinstance(ballot_data, dict), "ballot_data deve ser um dicionário."
    assert isinstance(voter_signature_hex, str), "voter_signature_hex deve ser uma string."
    assert isinstance(timestamp, str) and len(timestamp) > 0, "timestamp deve ser uma string não vazia."

    try:
        canonical_ballot_bytes = canonicalize_payload(ballot_data)
    except NotImplementedError:
        canonical_ballot_bytes = json.dumps(
            ballot_data,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    canonical_ballot_str = canonical_ballot_bytes.decode("utf-8")

    composite_payload = json.dumps(
        [
            previous_hash,
            index,
            voter_id,
            canonical_ballot_str,
            voter_signature_hex,
            timestamp,
        ],
        separators=(",", ":"),
    ).encode("utf-8")

    result = hashlib.sha256(composite_payload).hexdigest()
    assert isinstance(result, str) and len(result) == 64, "result deve ser um hash SHA-256 de 64 caracteres."
    return result


class AppendOnlyBulletinBoard:
    """Livro-razão público, verificável e somente de anexação do quadro de avisos.

    Args:
        db_path (str | None, optional): Caminho opcional para o banco SQLite.
            Precondition: ``db_path is None or (isinstance(db_path, str) and len(db_path) > 0)``.
    """

    def __init__(self, db_path: str | None = None) -> None:
        assert db_path is None or (isinstance(db_path, str) and len(db_path) > 0), (
            "db_path deve ser None ou uma string não vazia."
        )
        self.db_path: str | None = db_path
        self.chain: list[BulletinBlock] = []
        self._init_genesis()

    def _init_genesis(self) -> None:
        """Cria e anexa o bloco Gênesis."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            genesis_hash = compute_block_hash(
                previous_hash=GENESIS_PREVIOUS_HASH,
                index=0,
                voter_id="SYSTEM_GENESIS",
                ballot_data={"genesis": True},
                voter_signature_hex="GENESIS_SIGNATURE",
                timestamp=now,
            )
        except NotImplementedError:
            genesis_hash = "0" * 64

        genesis_block = BulletinBlock(
            index=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            block_hash=genesis_hash,
            voter_id="SYSTEM_GENESIS",
            ballot_data={"genesis": True},
            voter_signature_hex="GENESIS_SIGNATURE",
            timestamp=now,
        )
        self.chain.append(genesis_block)

    def append_ballot(
        self,
        voter_id: str,
        encrypted_ballot: dict[str, Any],
        signature_bytes: bytes,
    ) -> BulletinBlock:
        """Anexa uma cédula recém-depositada e autenticada ao quadro de avisos.

        Args:
            voter_id (str): Identificador do eleitor autor da cédula.
                Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
            encrypted_ballot (dict[str, Any]): Textos cifrados dos candidatos.
                Precondition: ``isinstance(encrypted_ballot, dict)``.
            signature_bytes (bytes): Assinatura digital RSA do eleitor.
                Precondition: ``isinstance(signature_bytes, (bytes, str))``.

        Returns:
            BulletinBlock: O bloco recém-criado e registrado na cadeia.
                Postcondition: ``isinstance(result, BulletinBlock) and result.index == len(self.chain) - 1``.
        """
        assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
        assert isinstance(encrypted_ballot, dict), "encrypted_ballot deve ser um dicionário."
        assert isinstance(signature_bytes, (bytes, str)), "signature_bytes deve ser bytes ou string."

        prev_block = self.chain[-1]
        new_index = len(self.chain)
        if isinstance(signature_bytes, bytes):
            sig_hex = signature_bytes.hex()
        else:
            sig_hex = str(signature_bytes)
        now = datetime.now(timezone.utc).isoformat()

        try:
            new_hash = compute_block_hash(
                previous_hash=prev_block.block_hash,
                index=new_index,
                voter_id=voter_id,
                ballot_data=encrypted_ballot,
                voter_signature_hex=sig_hex,
                timestamp=now,
            )
        except NotImplementedError:
            new_hash = f"DRAFT_BLOCK_HASH_{new_index}"

        block = BulletinBlock(
            index=new_index,
            previous_hash=prev_block.block_hash,
            block_hash=new_hash,
            voter_id=voter_id,
            ballot_data=encrypted_ballot,
            voter_signature_hex=sig_hex,
            timestamp=now,
        )
        self.chain.append(block)

        if self.db_path:
            with get_db_session(self.db_path) as session:
                save_bulletin_block(
                    session=session,
                    index=block.index,
                    previous_hash=block.previous_hash,
                    block_hash=block.block_hash,
                    voter_id=block.voter_id,
                    ballot_payload=block.ballot_data,
                    voter_signature_hex=block.voter_signature_hex,
                    timestamp=block.timestamp,
                )

        assert isinstance(block, BulletinBlock) and block.index == len(self.chain) - 1, (
            "block deve corresponder ao último bloco da cadeia."
        )
        return block

    def verify_chain_integrity(self) -> bool:
        """Verifica a continuidade criptográfica completa da cadeia de hashes do Gênesis ao fim.

        Returns:
            bool: ``True`` se todos os hashes conferirem e a cadeia estiver íntegra;
                ``False`` caso seja detectada adulteração.
                Postcondition: ``isinstance(result, bool)``.
        """
        if not self.chain:
            result = False
            assert isinstance(result, bool), "result deve ser um booleano."
            return result

        for expected_index, block in enumerate(self.chain):
            if block.index != expected_index:
                return False

            if expected_index == 0:
                if block.previous_hash != GENESIS_PREVIOUS_HASH:
                    return False
            else:
                prev_block = self.chain[expected_index - 1]
                if block.previous_hash != prev_block.block_hash:
                    return False

            recomputed_hash = compute_block_hash(
                previous_hash=block.previous_hash,
                index=block.index,
                voter_id=block.voter_id,
                ballot_data=block.ballot_data,
                voter_signature_hex=block.voter_signature_hex,
                timestamp=block.timestamp,
            )
            if block.block_hash != recomputed_hash:
                return False

        return True

    def export_chain_json(self) -> str:
        """Exporta toda a cadeia do livro-razão para uma string JSON.

        Returns:
            str: Representação JSON indentada da cadeia.
                Postcondition: ``isinstance(result, str) and len(result) > 0``.
        """
        result = json.dumps([b.to_dict() for b in self.chain], indent=2)
        assert isinstance(result, str) and len(result) > 0, "result deve ser uma string JSON não vazia."
        return result

    def load_from_list(self, blocks: list[dict[str, Any]]) -> None:
        """Carrega a cadeia do quadro de avisos a partir de uma lista de dicionários de blocos.

        Args:
            blocks (list[dict[str, Any]]): Lista de dicionários representando blocos.
                Precondition: ``isinstance(blocks, list)``.
        """
        assert isinstance(blocks, list), "blocks deve ser uma lista."
        self.chain = [BulletinBlock.from_dict(b) for b in blocks]


__all__ = [
    "BulletinBlock",
    "compute_block_hash",
    "AppendOnlyBulletinBoard",
]
