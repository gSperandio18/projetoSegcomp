"""Pacote do Sistema de Votação Eletrônica Segura.

Arquitetura de Votação Eletrônica Verificável utilizando ElGamal Exponencial,
Geração Distribuída de Chaves (DKG), Quadro de Avisos Somente de Anexação e Assinaturas RSA.
"""

from evoting.auditor import ElectionAuditor
from evoting.authority import ElectionAuthority
from evoting.ballot import BallotContainer
from evoting.bulletin_board import AppendOnlyBulletinBoard
from evoting.receipt import VoterReceipt
from evoting.server import ElectionServer
from evoting.voter import Voter

__version__ = "1.0.0"

__all__ = [
    "Voter",
    "ElectionAuthority",
    "BallotContainer",
    "AppendOnlyBulletinBoard",
    "VoterReceipt",
    "ElectionAuditor",
    "ElectionServer",
]
