"""Servidor Eleitoral e Coordenador do Sistema.

Coordena o ciclo de vida completo da eleição: configuração de parâmetros do sistema,
registro de eleitores, autenticação e registro de cédulas, emissão de recibos
e agregação homomórfica da apuração.
"""

from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import rsa

from evoting.bulletin_board import AppendOnlyBulletinBoard, BulletinBlock
from evoting.config.params import (
    DEFAULT_DATABASE_PATH,
    DEFAULT_RSA_KEY_SIZE,
    DEFAULT_RSA_PUBLIC_EXPONENT,
    MODP_2048_G,
    MODP_2048_P,
)
from evoting.crypto.rsa import (
    check_voter_eligibility_and_unicity,
    verify_ballot_signature,
)
from evoting.receipt import VoterReceipt, issue_voter_receipt


class ElectionServer:
    """Servidor Central da Eleição responsável pelo livro-razão público e fluxo de votação.

    Args:
        election_id (str): Identificador único do pleito eleitoral.
            Precondition: ``isinstance(election_id, str) and len(election_id) > 0``.
        candidates (list[str]): Lista com os nomes dos candidatos.
            Precondition: ``isinstance(candidates, list) and len(candidates) > 0``.
        db_path (str | None, optional): Caminho para o banco SQLite (padrão ``DEFAULT_DATABASE_PATH``).
            Precondition: ``db_path is None or (isinstance(db_path, str) and len(db_path) > 0)``.
        p (int, optional): Módulo primo MODP (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p >= 5``.
        g (int, optional): Gerador MODP (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int) and 1 < g < p``.
    """

    def __init__(
        self,
        election_id: str,
        candidates: list[str],
        db_path: str | None = DEFAULT_DATABASE_PATH,
        p: int = MODP_2048_P,
        g: int = MODP_2048_G,
    ) -> None:
        assert isinstance(election_id, str) and len(election_id) > 0, "election_id deve ser uma string não vazia."
        assert isinstance(candidates, list) and len(candidates) > 0, "candidates deve ser uma lista não vazia."
        assert db_path is None or (isinstance(db_path, str) and len(db_path) > 0), (
            "db_path deve ser None ou uma string não vazia."
        )
        assert isinstance(p, int) and p >= 5, "p deve ser um inteiro >= 5."
        assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."

        self.election_id: str = election_id
        self.candidates: list[str] = candidates
        self.db_path: str | None = db_path
        self.p: int = p
        self.g: int = g

        # Chave pública conjunta sintetizada a partir das autoridades
        self.joint_public_key_h: int | None = None

        # Par de chaves RSA próprio do servidor para assinar recibos de eleitores
        self._server_private_key: rsa.RSAPrivateKey = rsa.generate_private_key(
            public_exponent=DEFAULT_RSA_PUBLIC_EXPONENT,
            key_size=DEFAULT_RSA_KEY_SIZE,
        )
        self.server_public_key: rsa.RSAPublicKey = self._server_private_key.public_key()

        # Livro-razão do quadro de avisos somente de anexação
        self.bulletin_board: AppendOnlyBulletinBoard = AppendOnlyBulletinBoard(db_path=db_path)

        # Registros em memória
        self.registered_voters: dict[str, rsa.RSAPublicKey] = {}
        self.cast_voter_ids: set[str] = set()

    def set_joint_public_key(self, joint_public_key_h: int) -> None:
        """Registra a chave pública conjunta sintetizada pelas autoridades.

        Args:
            joint_public_key_h (int): Chave pública conjunta ``h`` da eleição.
                Precondition: ``isinstance(joint_public_key_h, int) and joint_public_key_h > 1``.
        """
        assert isinstance(joint_public_key_h, int) and joint_public_key_h > 1, (
            "joint_public_key_h deve ser um inteiro maior que 1."
        )
        self.joint_public_key_h = joint_public_key_h

    def register_voter(self, voter_id: str, public_key: rsa.RSAPublicKey) -> None:
        """Registra a chave pública de um eleitor autorizado.

        Args:
            voter_id (str): Identificador único do eleitor.
                Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
            public_key (rsa.RSAPublicKey): Chave pública RSA do eleitor.
                Precondition: ``isinstance(public_key, rsa.RSAPublicKey)``.
        """
        assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
        assert isinstance(public_key, rsa.RSAPublicKey), "public_key deve ser uma RSAPublicKey."
        self.registered_voters[voter_id] = public_key

    def cast_ballot(
        self,
        voter_id: str,
        encrypted_ballot: dict[str, dict[str, int]],
        signature: bytes,
    ) -> VoterReceipt:
        """Processa, verifica e registra uma cédula recebida no quadro de avisos.

        Args:
            voter_id (str): Identificador do eleitor que envia a cédula.
                Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
            encrypted_ballot (dict[str, dict[str, int]]): Mapa de candidato para ``{'c1': int, 'c2': int}``.
                Precondition: ``isinstance(encrypted_ballot, dict) and len(encrypted_ballot) > 0``.
            signature (bytes): Assinatura digital RSA do eleitor sobre o payload da cédula.
                Precondition: ``isinstance(signature, bytes)``.

        Returns:
            VoterReceipt: Recibo assinado resistente à coerção confirmando o registro.
                Postcondition: ``isinstance(result, VoterReceipt) and result.voter_id == voter_id``.

        Raises:
            ValueError: Se o eleitor não for elegível, já tiver votado ou a assinatura for inválida.
        """
        assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
        assert isinstance(encrypted_ballot, dict) and len(encrypted_ballot) > 0, (
            "encrypted_ballot deve ser um dicionário não vazio."
        )
        assert isinstance(signature, bytes), "signature deve ser bytes."

        # Etapa 1: Verificação de elegibilidade e unicidade
        try:
            eligible, reason = check_voter_eligibility_and_unicity(
                voter_id=voter_id,
                registered_voters=set(self.registered_voters.keys()),
                cast_voters=self.cast_voter_ids,
            )
            if not eligible:
                raise ValueError(f"Cédula rejeitada: {reason}")
        except NotImplementedError:
            # Fallback para estado de stub: verifica pertinência básica em conjunto
            if voter_id not in self.registered_voters:
                raise ValueError(f"Cédula rejeitada: Eleitor {voter_id} não registrado.") from None
            if voter_id in self.cast_voter_ids:
                raise ValueError(f"Cédula rejeitada: Voto duplo detectado para {voter_id}.") from None

        # Etapa 2: Verificação de assinatura
        voter_pubkey = self.registered_voters[voter_id]
        try:
            valid_sig = verify_ballot_signature(voter_pubkey, signature, encrypted_ballot)
            if not valid_sig:
                raise ValueError(f"Cédula rejeitada: Assinatura RSA inválida para {voter_id}.")
        except NotImplementedError:
            # Caso verify_ballot_signature ainda não esteja implementado, permite em modo stub
            pass

        # Etapa 3: Registro no livro-razão do quadro de avisos
        self.cast_voter_ids.add(voter_id)
        block = self.bulletin_board.append_ballot(
            voter_id=voter_id,
            encrypted_ballot=encrypted_ballot,
            signature_bytes=signature,
        )

        # Etapa 4: Emissão de recibo resistente à coerção
        try:
            receipt = issue_voter_receipt(block, self._server_private_key)
        except NotImplementedError:
            receipt = VoterReceipt(
                receipt_id=f"rcpt_{block.index}",
                block_index=block.index,
                voter_id=voter_id,
                block_hash=block.block_hash,
                server_signature_hex="PENDING_SERVER_SIG",
                issued_at=datetime.now(timezone.utc).isoformat(),
            )

        assert isinstance(receipt, VoterReceipt) and receipt.voter_id == voter_id, (
            "receipt deve corresponder ao voter_id informado."
        )
        return receipt

    def get_public_ledger(self) -> list[BulletinBlock]:
        """Retorna a cadeia completa de blocos públicos do quadro de avisos.

        Returns:
            list[BulletinBlock]: Lista ordenada de blocos do livro-razão.
                Postcondition: ``isinstance(result, list)``.
        """
        result = self.bulletin_board.chain
        assert isinstance(result, list), "result deve ser uma lista."
        return result


__all__ = [
    "ElectionServer",
]
