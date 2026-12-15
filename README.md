# Automação de Auditoria de Controles Gerais de TI (ITGC / IAM) em Python

Script em Python desenvolvido para automatizar testes substantivos de revisão de acessos (User Access Review) sobre extrações do Active Directory e sistemas corporativos, alinhado a práticas de **ITGC**, **ISO/IEC 27001 (A.5.18 e A.8.2)** e **NIST CSF**.

## Controles Automatizados
1. **ITGC-IAM-01 (Revogação de Desligados):** Cruza base do Active Directory com status do RH para detectar contas ativas de colaboradores desligados (contas órfãs).
2. **ITGC-IAM-02 (Contas Dormentes):** Identifica contas ativas sem logon acima de 90 dias.
3. **ITGC-IAM-03 (Acesso Privilegiado & MFA):** Verifica contas em grupos administrativos (`DOMAIN_ADMINS`) sem MFA habilitado.
4. **ITGC-IAM-04 (Segregação de Funções — SoD):** Detecta acúmulo de perfis conflitantes (`SOLICITANTE_PAGAMENTO` + `APROVADOR_PAGAMENTO`).

## Como Executar
```bash
python auditoria_itgc_ad.py
```
O script exibe os apontamentos no terminal e exporta a evidência estruturada em `relatorio_auditoria_itgc.json`.
