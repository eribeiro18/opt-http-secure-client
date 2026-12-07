# opt-http-secure-client

Lib de comunicação mTLS/SOAP com a SEFAZ, assinatura XMLDSig de NF-e e serialização JAXB/AXIOM usando certificado digital A1 (`.pfx`). **Tipo: lib.**

## Stack
Java 25 · Spring Boot 3.5.7 · Apache HttpClient / Axis2 1.8.2 / Axiom 2.0.0 · BouncyCastle 1.77 · Jakarta XML Bind · Maven · `br.com.optimus:opt-http-secure-client:0.0.1-SNAPSHOT`.

## Pré-requisitos
JDK 25 e Maven. Em runtime (na API consumidora): diretório com certificado A1 (`.pfx`) e truststore `cacerts_nfe.jks`. Sem Mongo, Kafka ou Node.

## Configuração
Variável de ambiente principal:
- `CERTIFICATE_PATH`: diretório dos certificados `.pfx` e do truststore `cacerts_nfe.jks` (default `./../environment/cert/` no configurador; nunca versionar `.pfx` nem senhas).

## Build e testes
```bash
mvn clean install   # instala no repositório Maven local
```
Possui apenas o teste padrão `contextLoads`.

## Porta e Swagger
N/A (lib).

## Dependências internas e interações
- Não depende de libs `opt-*`.
- Consumida pelo módulo `nfe` do `opt-commerce-api` para assinar XMLs e comunicar-se com os webservices SOAP da SEFAZ.

## Documentação
Detalhes de uso, segurança e irregularidades conhecidas: [docs/PROJECT.md](docs/PROJECT.md). Visão cruzada do ecossistema: `ARCHITECTURE.md` no repositório `opt-docs`.
