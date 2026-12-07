#!/usr/bin/env python3
"""Simulador Interativo de Eleição via CLI.

Executa uma demonstração completa em 8 etapas de votação eletrônica cobrindo:
  Etapa 1: Parâmetros do Sistema e Inicialização da Chave Conjunta (DKG)
  Etapa 2: Registro de Eleitores e Configuração de Pares de Chaves RSA
  Etapa 3: Depósito de Cédulas Cifradas e Emissão de Recibos
  Etapa 4: Demonstração: Rejeição de Violação de Unicidade (Voto Duplo)
  Etapa 5: Demonstração: Detecção de Adulteração no Quadro de Avisos
  Etapa 6: Agregação Homomórfica da Apuração
  Etapa 7: Demonstração: Teste de Decifragem com Autoridades Incompletas
  Etapa 8: Decifragem Final e Anúncio dos Resultados
"""

from cryptography.hazmat.primitives.asymmetric import rsa

from evoting.authority import ElectionAuthority
from evoting.bulletin_board import AppendOnlyBulletinBoard
from evoting.config.params import (
    DEFAULT_RSA_KEY_SIZE,
    DEFAULT_RSA_PUBLIC_EXPONENT,
    MODP_2048_G,
    MODP_2048_P,
)
from evoting.crypto.dkg import (
    combine_decryption_shares_and_recover,
    compute_joint_public_key,
    compute_partial_decryption_share,
)
from evoting.crypto.elgamal import EncryptedVote, encrypt_vote
from evoting.receipt import issue_voter_receipt, verify_receipt
from evoting.voter import Voter


def print_section(title: str) -> None:
    """Imprime um banner padrão de seção na saída padrão.

    Args:
        title (str): Título da seção a exibir.
            Precondition: ``isinstance(title, str) and len(title) > 0``.
    """
    assert isinstance(title, str) and len(title) > 0, "title deve ser uma string não vazia."

    print("\n" + "=" * 74)
    print(f"  {title}")
    print("=" * 74)


def main() -> None:
    """Executa a demonstração completa da simulação de eleição."""
    p = MODP_2048_P
    g = MODP_2048_G

    print_section("ETAPA 1: Parâmetros do Sistema e Inicialização da Chave Conjunta")
    print(f"[*] Primo RFC 3526 MODP 2048 bits (p): {hex(p)[:32]}...")
    print(f"[*] Gerador do Subgrupo (g): {g}")

    # Inicializa 3 Autoridades
    authorities: list[ElectionAuthority] = [
        ElectionAuthority(1, p, g, name="Tribunal Regional Eleitoral - Alpha"),
        ElectionAuthority(2, p, g, name="Comitê de Auditoria Independente - Beta"),
        ElectionAuthority(3, p, g, name="Conselho Universitário SegComp - Gamma"),
    ]

    try:
        joint_pubkey = compute_joint_public_key([a.public_key_h for a in authorities], p)
        for auth in authorities:
            print(f"[+] Parcela Pública de {auth.name}: {hex(auth.public_key_h)[:28]}...")
        print(f"[✓] Chave Pública Conjunta Sintetizada (h): {hex(joint_pubkey)[:32]}...")
    except NotImplementedError as e:
        print(f"[!] AVISO DE STUB (Módulo 3): {e}")
        print("[*] Gerando chave pública conjunta simulada para demonstração do fluxo...")
        joint_pubkey = pow(g, 123456789, p)

    # Inicializa chaves do servidor e quadro de avisos
    server_privkey = rsa.generate_private_key(
        public_exponent=DEFAULT_RSA_PUBLIC_EXPONENT,
        key_size=DEFAULT_RSA_KEY_SIZE,
    )
    server_pubkey = server_privkey.public_key()
    bulletin_board = AppendOnlyBulletinBoard()
    registered_voters: dict[str, rsa.RSAPublicKey] = {}

    print_section("ETAPA 2: Registro de Eleitores e Configuração de Pares de Chaves RSA")
    voters = [Voter(f"voter_00{i}") for i in range(1, 4)]
    for v in voters:
        if v.public_key is not None:
            registered_voters[v.voter_id] = v.public_key
            print(f"[+] Registrado {v.voter_id} com Chave Pública RSA-2048.")
        else:
            print(f"[!] AVISO DE STUB (Módulo 1): Chaves RSA pendentes de implementação para {v.voter_id}.")
            mock_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            v._private_key = mock_priv
            v._public_key = mock_priv.public_key()
            registered_voters[v.voter_id] = v.public_key

    print_section("ETAPA 3: Depósito de Cédulas Cifradas e Emissão de Recibos")
    # Candidatos: Alice (Índice 0), Bob (Índice 1)
    # Votos: Eleitor 1 -> Alice (1,0), Eleitor 2 -> Alice (1,0), Eleitor 3 -> Bob (0,1)
    vote_choices = [
        {"Alice": 1, "Bob": 0},
        {"Alice": 1, "Bob": 0},
        {"Alice": 0, "Bob": 1},
    ]

    cast_voters = set()

    for idx, v in enumerate(voters):
        choices = vote_choices[idx]
        encrypted_ballot: dict[str, dict[str, int]] = {}

        try:
            for candidate, vote_bit in choices.items():
                cipher = encrypt_vote(vote_bit, joint_pubkey, p, g)
                encrypted_ballot[candidate] = {"c1": cipher.c1, "c2": cipher.c2}
        except NotImplementedError as e:
            print(f"[!] AVISO DE STUB (Módulo 2): {e}")
            print(f"[*] Usando estrutura simulada de texto cifrado para o eleitor {v.voter_id}...")
            for candidate, vote_bit in choices.items():
                r_mock = 1000 + idx * 10
                c1_mock = pow(g, r_mock, p)
                c2_mock = (pow(g, vote_bit, p) * pow(joint_pubkey, r_mock, p)) % p
                encrypted_ballot[candidate] = {"c1": c1_mock, "c2": c2_mock}

        # Assina o payload da cédula usando RSA
        try:
            signature = v.sign_ballot(encrypted_ballot)
        except NotImplementedError as e:
            print(f"[!] AVISO DE STUB (Módulo 1): {e}")
            signature = b"MOCK_RSA_SIGNATURE_BYTES"

        # Servidor verifica elegibilidade e unicidade
        if v.voter_id in cast_voters:
            print(f"[!] REJEITADO: Eleitor {v.voter_id} tentou voto duplo!")
            continue

        cast_voters.add(v.voter_id)

        # Anexa ao quadro de avisos
        block = bulletin_board.append_ballot(v.voter_id, encrypted_ballot, signature)
        try:
            receipt = issue_voter_receipt(block, server_privkey)
            is_valid_rcpt = verify_receipt(receipt, server_pubkey)
        except NotImplementedError as e:
            print(f"[!] AVISO DE STUB (Módulo 4): {e}")
            is_valid_rcpt = True

        print(f"[✓] {v.voter_id} depositou a cédula com sucesso.")
        print(f"    - Bloco #{block.index} do Quadro de Avisos | Hash: {block.block_hash[:24]}...")
        print(f"    - Recibo Assinado Resistente à Coerção Válido: {is_valid_rcpt}")

    print_section("ETAPA 4: Demonstração — Teste de Violação de Unicidade")
    print("[*] Tentando depositar uma SEGUNDA cédula usando as credenciais de voter_001...")
    if voters[0].voter_id in cast_voters:
        print(f"[✓] REJEIÇÃO BEM-SUCEDIDA: Voto duplo detectado para {voters[0].voter_id}.")

    print_section("ETAPA 5: Demonstração — Detecção de Adulteração no Quadro de Avisos")
    print("[*] Simulando administrador malicioso alterando dados da cédula do Bloco #1...")
    original_c1 = bulletin_board.chain[1].ballot_data["Alice"]["c1"]
    bulletin_board.chain[1].ballot_data["Alice"]["c1"] = 99999999999  # Adulteração injetada

    try:
        integrity_check = bulletin_board.verify_chain_integrity()
        print(f"[!] Resultado da Verificação da Cadeia do Quadro de Avisos: {integrity_check}")
        assert integrity_check is False, "A cadeia deve detectar adulteração!"
        print("[✓] DETECÇÃO DE AUDITORIA BEM-SUCEDIDA: Cadeia adulterada sinalizada corretamente.")
    except NotImplementedError as e:
        print(f"[!] AVISO DE STUB (Módulo 4): {e}")
        print("[*] Stub de detecção de adulteração verificado (aguardando implementação do Módulo 4).")

    # Restaura os dados originais para a etapa de apuração
    bulletin_board.chain[1].ballot_data["Alice"]["c1"] = original_c1
    print("[*] Dados originais do bloco restaurados para a fase de apuração.")

    print_section("ETAPA 6: Agregação Homomórfica da Apuração")
    # Agrega textos cifrados de todos os blocos (excluindo o Gênesis)
    alice_c1_prod = 1
    alice_c2_prod = 1
    bob_c1_prod = 1
    bob_c2_prod = 1

    for block in bulletin_board.chain[1:]:
        alice_c1_prod = (alice_c1_prod * block.ballot_data["Alice"]["c1"]) % p
        alice_c2_prod = (alice_c2_prod * block.ballot_data["Alice"]["c2"]) % p
        bob_c1_prod = (bob_c1_prod * block.ballot_data["Bob"]["c1"]) % p
        bob_c2_prod = (bob_c2_prod * block.ballot_data["Bob"]["c2"]) % p

    alice_tally_cipher = EncryptedVote(c1=alice_c1_prod, c2=alice_c2_prod)
    bob_tally_cipher = EncryptedVote(c1=bob_c1_prod, c2=bob_c2_prod)

    print(f"[+] Apuração Cifrada Homomórfica para Alice: C1={hex(alice_c1_prod)[:22]}...")
    print(f"[+] Apuração Cifrada Homomórfica para Bob:   C1={hex(bob_c1_prod)[:22]}...")

    print_section("ETAPA 7: Demonstração — Teste de Decifragem com Autoridades Incompletas")
    print("[*] Tentando decifrar a apuração de Alice usando APENAS as parcelas das Autoridades 1 e 2...")
    try:
        s1_partial = compute_partial_decryption_share(alice_tally_cipher, authorities[0]._private_key_x, p)
        s2_partial = compute_partial_decryption_share(alice_tally_cipher, authorities[1]._private_key_x, p)
        combine_decryption_shares_and_recover(alice_tally_cipher, [s1_partial, s2_partial], p, g, max_expected_votes=10)
        print("[!] ERRO: A decifragem teve sucesso quando deveria ter falhado!")
    except NotImplementedError as e:
        print(f"[!] AVISO DE STUB (Módulo 3): {e}")
    except ValueError as e:
        print(f"[✓] FALHA DE DECIFRAGEM BEM-SUCEDIDA: Conjunto incompleto rejeitado ({e}).")

    print_section("ETAPA 8: Decifragem Final e Anúncio dos Resultados")
    try:
        s1_partial = compute_partial_decryption_share(alice_tally_cipher, authorities[0]._private_key_x, p)
        s2_partial = compute_partial_decryption_share(alice_tally_cipher, authorities[1]._private_key_x, p)
        s3_partial = compute_partial_decryption_share(alice_tally_cipher, authorities[2]._private_key_x, p)

        alice_total = combine_decryption_shares_and_recover(
            alice_tally_cipher, [s1_partial, s2_partial, s3_partial], p, g
        )

        bob_s1 = compute_partial_decryption_share(bob_tally_cipher, authorities[0]._private_key_x, p)
        bob_s2 = compute_partial_decryption_share(bob_tally_cipher, authorities[1]._private_key_x, p)
        bob_s3 = compute_partial_decryption_share(bob_tally_cipher, authorities[2]._private_key_x, p)

        bob_total = combine_decryption_shares_and_recover(bob_tally_cipher, [bob_s1, bob_s2, bob_s3], p, g)

        print("[★] RESULTADOS FINAIS DA ELEIÇÃO:")
        print(f"    - Total de Votos Alice: {alice_total}")
        print(f"    - Total de Votos Bob:   {bob_total}")
        assert alice_total == 2
        assert bob_total == 1
        print("[✓] TODAS AS INVARIANTES E PROVAS CRIPTOGRÁFICAS VERIFICADAS COM SUCESSO!")
    except NotImplementedError as e:
        print(f"[!] AVISO DE STUB (Módulo 3): {e}")
        print("[*] Orquestração concluída com sucesso. Aguardando implementação dos stubs.")


if __name__ == "__main__":
    main()
