"""Estruturas de dados e construção de cédulas cifradas."""

import json
from dataclasses import dataclass, field
from typing import Any

from evoting.crypto.elgamal import EncryptedVote, encrypt_vote


@dataclass
class CandidateCiphertext:
    """Representa o texto cifrado ElGamal associado a um candidato específico.

    Attributes:
        candidate (str): Nome ou identificador do candidato.
        c1 (int): Primeira componente do texto cifrado.
        c2 (int): Segunda componente do texto cifrado.
    """

    candidate: str
    c1: int
    c2: int

    def to_dict(self) -> dict[str, Any]:
        """Converte o texto cifrado do candidato para dicionário.

        Returns:
            dict[str, Any]: Dicionário com as chaves ``candidate``, ``c1`` e ``c2``.
                Postcondition: ``isinstance(result, dict) and "candidate" in result``.
        """
        result = {
            "candidate": self.candidate,
            "c1": self.c1,
            "c2": self.c2,
        }
        assert isinstance(result, dict) and "candidate" in result, "result deve ser um dicionário contendo candidate."
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CandidateCiphertext":
        """Reconstrói um ``CandidateCiphertext`` a partir de um dicionário.

        Args:
            data (dict[str, Any]): Dicionário contendo ``candidate``, ``c1`` e ``c2``.
                Precondition: ``isinstance(data, dict) and "candidate" in data and "c1" in data and "c2" in data``.

        Returns:
            CandidateCiphertext: Instância reconstruída.
                Postcondition: ``isinstance(result, CandidateCiphertext)``.
        """
        assert isinstance(data, dict) and "candidate" in data and "c1" in data and "c2" in data, (
            "data deve conter candidate, c1 e c2."
        )
        result = cls(
            candidate=str(data["candidate"]),
            c1=int(data["c1"]),
            c2=int(data["c2"]),
        )
        assert isinstance(result, CandidateCiphertext), "result deve ser uma instância de CandidateCiphertext."
        return result


@dataclass
class BallotContainer:
    """Contêiner de cédula eleitoral contendo votos cifrados por candidato.

    Attributes:
        votes (dict[str, EncryptedVote]): Mapeamento de candidato para voto cifrado.
        metadata (dict[str, Any]): Metadados opcionais da cédula.
    """

    votes: dict[str, EncryptedVote] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_candidate_vote(self, candidate: str, cipher: EncryptedVote) -> None:
        """Adiciona o voto cifrado de um candidato à cédula.

        Args:
            candidate (str): Nome do candidato.
                Precondition: ``isinstance(candidate, str) and len(candidate) > 0``.
            cipher (EncryptedVote): Texto cifrado ElGamal do voto.
                Precondition: ``isinstance(cipher, EncryptedVote)``.
        """
        assert isinstance(candidate, str) and len(candidate) > 0, "candidate deve ser uma string não vazia."
        assert isinstance(cipher, EncryptedVote), "cipher deve ser um EncryptedVote."

        self.votes[candidate] = cipher

    def to_dict(self) -> dict[str, dict[str, int]]:
        """Serializa os votos da cédula para um dicionário ordenado por candidato.

        Returns:
            dict[str, dict[str, int]]: Dicionário ``{candidato: {"c1": int, "c2": int}}``.
                Postcondition: ``isinstance(result, dict)``.
        """
        result = {cand: {"c1": cipher.c1, "c2": cipher.c2} for cand, cipher in sorted(self.votes.items())}
        assert isinstance(result, dict), "result deve ser um dicionário."
        return result

    def to_json(self) -> str:
        """Serializa a cédula para uma string JSON canônica com chaves ordenadas.

        Returns:
            str: Representação JSON da cédula.
                Postcondition: ``isinstance(result, str) and len(result) > 0``.
        """
        result = json.dumps(self.to_dict(), sort_keys=True)
        assert isinstance(result, str) and len(result) > 0, "result deve ser uma string JSON não vazia."
        return result

    @classmethod
    def from_dict(cls, data: dict[str, dict[str, int]]) -> "BallotContainer":
        """Reconstrói um ``BallotContainer`` a partir de um dicionário de votos cifrados.

        Args:
            data (dict[str, dict[str, int]]): Dicionário mapeando candidato para ``{"c1": ..., "c2": ...}``.
                Precondition: ``isinstance(data, dict)``.

        Returns:
            BallotContainer: Contêiner reconstruído com os votos cifrados.
                Postcondition: ``isinstance(result, BallotContainer)``.
        """
        assert isinstance(data, dict), "data deve ser um dicionário."

        container = cls()
        for cand, c_dict in data.items():
            cipher = EncryptedVote(c1=int(c_dict["c1"]), c2=int(c_dict["c2"]))
            container.add_candidate_vote(cand, cipher)

        assert isinstance(container, BallotContainer), "container deve ser um BallotContainer."
        return container

    @classmethod
    def create_encrypted_ballot(
        cls,
        candidate_choices: dict[str, int],
        joint_public_key_h: int,
        p: int,
        g: int,
    ) -> "BallotContainer":
        """Cria uma cédula cifrada validando exatamente um voto válido (``1``) entre os candidatos.

        Args:
            candidate_choices (dict[str, int]): Mapa ``{candidato: bit}`` onde cada bit é ``0`` ou ``1``.
                Precondition: ``isinstance(candidate_choices, dict) and len(candidate_choices) > 0``.
            joint_public_key_h (int): Chave pública conjunta ``h`` da eleição.
                Precondition: ``isinstance(joint_public_key_h, int)``.
            p (int): Módulo primo ``p``.
                Precondition: ``isinstance(p, int)``.
            g (int): Gerador do grupo ``g``.
                Precondition: ``isinstance(g, int)``.

        Returns:
            BallotContainer: Cédula cifrada contendo os textos cifrados de cada candidato.
                Postcondition: ``isinstance(result, BallotContainer) and len(result.votes) == len(candidate_choices)``.

        Raises:
            ValueError: Se algum voto não for ``0`` ou ``1``, ou se a soma dos votos não for ``1``.
        """
        assert isinstance(candidate_choices, dict) and len(candidate_choices) > 0, (
            "candidate_choices deve ser um dicionário não vazio."
        )
        assert isinstance(joint_public_key_h, int), "joint_public_key_h deve ser um inteiro."
        assert isinstance(p, int), "p deve ser um inteiro."
        assert isinstance(g, int), "g deve ser um inteiro."

        if any(type(vote_bit) is not int or vote_bit not in (0, 1) for vote_bit in candidate_choices.values()):
            raise ValueError("Cada voto de candidato deve ser 0 ou 1")

        if sum(candidate_choices.values()) != 1:
            raise ValueError("Selecione exatamente um candidato")

        container = cls()
        for candidate, vote_bit in candidate_choices.items():
            cipher = encrypt_vote(vote_bit, joint_public_key_h, p, g)
            container.add_candidate_vote(candidate, cipher)

        assert isinstance(container, BallotContainer) and len(container.votes) == len(candidate_choices), (
            "container deve conter exatamente os candidatos informados."
        )
        return container


__all__ = [
    "CandidateCiphertext",
    "BallotContainer",
]
