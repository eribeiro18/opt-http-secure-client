# opt-http-secure-client — Documentação do projeto

> Documento único do projeto (substitui `docs/PROJECT_OVERVIEW.md`). Idioma: pt-BR. Conferido contra o código. Visão cruzada do ecossistema: `ARCHITECTURE.md` (repositório `opt-docs`).

## 1. Visão geral
Lib de comunicação **mTLS/SOAP com a SEFAZ**, **assinatura XMLDSig** de documentos fiscais (NF-e / eventos) e **serialização/desserialização XML via JAXB/AXIOM**. Utiliza certificado digital modelo **A1 (`.pfx` / PKCS12)** e truststore (`cacerts_nfe.jks`).

- Tipo: lib Java (jar, `spring-boot-maven-plugin` com `<skip>true</skip>`, sem auto-configuração Spring).
- Posição: consumida pelo módulo `nfe` do `opt-commerce-api`. Não depende de outras libs `opt-*`.

## 2. Stack e dependências
| Item | Valor |
|---|---|
| Java | 25 |
| Spring Boot | 3.5.7 (`spring-boot-starter-parent`) |
| Coordenadas | `br.com.optimus:opt-http-secure-client:0.0.1-SNAPSHOT` (**SNAPSHOT**) |
| Libs internas | nenhuma |
| Principais | `spring-boot-starter`, `jakarta.xml.bind-api`, `axis2-*` 1.8.2 (`kernel`, `xmlbeans`, `adb`, `transport-local`, `transport-http`), `axiom-api`/`axiom-impl` 2.0.0, `bcprov-jdk18on` 1.77, `commons-httpclient` 3.1, `xercesImpl` 2.12.2, `commons-codec`, `commons-lang3`, `lombok` 1.18.42 (`optional`) |

## 3. Estrutura de pacotes/pastas
Pacote base `br.com.opt.http.secure.client.security` (atenção: usa `br.com.opt`, diferente do `groupId` `br.com.optimus`):
```
src/main/java/br/com/opt/http/secure/client/security/
├── ClientHttpsSecurity               # cliente Apache HttpClient (GET/POST SOAP 1.1/1.2) + extração de tag XML
├── TlsSecurityConfigurator           # @Builder/@Data; propriedades/path de certificado, BouncyCastle, System properties TLS
├── commons/
│   └── ClientHttpsSecurityCommons    # carga de KeyStore (.pfx) e TrustStore (cacerts_nfe.jks), SSLContext
├── util/
│   ├── NFeXmlSigner                  # @Builder/@Data; assinatura XMLDSig enveloped (SHA-1 / RSA-SHA1)
│   └── XmlJaxbHandler                # @Builder/@Data; JAXB marshal/unmarshal, AXIOM OMElement, DOM→String, normalização
└── exception/
    ├── ClientSecurityException       # checked exception (HTTP/TLS/KeyStore)
    ├── NFeXmlSignerException         # RuntimeException (assinatura XML)
    └── XmlJaxbHandlerException       # RuntimeException (JAXB/XML)
src/main/resources/application.yml    # app.directory.path e spring.application.name
src/test/java/br/com/opt/http/secure/client/
└── OptHttpSecureClientApplicationTests  # teste padrão contextLoads
```

## 4. Padrões e convenções
- Sem camadas Controller/Service/Repository, `Response`/`ErrorDto`, soft delete ou auditoria (lib utilitária/infraestrutura).
- Classes utilitárias usam Lombok (`@Builder`, `@Data`); `ClientHttpsSecurity` usa construtores diretos e herança (`ClientHttpsSecurity → ClientHttpsSecurityCommons → TlsSecurityConfigurator`).
- Exceções próprias por responsabilidade (`ClientSecurityException`, `NFeXmlSignerException`, `XmlJaxbHandlerException`).

### Como usar no `opt-commerce-api`
1. Instalar localmente (`mvn clean install`) e declarar `br.com.optimus:opt-http-secure-client:0.0.1-SNAPSHOT` no `pom.xml`.
2. Garantir a variável `CERTIFICATE_PATH` apontando para o diretório com os `.pfx` e o truststore `cacerts_nfe.jks`.
3. **Assinar XML (ex.: `infNFe`)**:
```java
String signedXml = NFeXmlSigner.builder()
    .pfxFilePath(pfxPath)
    .pfxPassword(pfxPassword)
    .xml(rawXml)
    .tagToSign("infNFe")
    .build()
    .signXmlDocument();
```
4. **Enviar SOAP e extrair tag da resposta**:
```java
var client = new ClientHttpsSecurity(pfxPath, pfxPassword, url, soapEnvelope, soapAction, true, "POST");
String xmlRetorno = client.requestAndExtractXmlTag("nfeResultMsg");
```
5. **Marshal / Unmarshal JAXB**:
```java
String xml = XmlJaxbHandler.builder().clazz(TEnviNFe.class).data(obj).build().convertString();
Object parsed = XmlJaxbHandler.builder().clazz(TRetEnviNFe.class).xml(xmlRetorno).build().convertToObject();
```

## 5. Segurança
- **Autenticação mTLS:** carrega o certificado A1 (`.pfx`, `PKCS12`) como `KeyStore` e `cacerts_nfe.jks` (`JKS`, senha default `changeit`) como `TrustStore`.
- **Assinatura XML:** XMLDSig enveloped (`CanonicalizationMethod.INCLUSIVE`, `DigestMethod.SHA1`, `rsa-sha1`), anexando `X509Data` da chave do PFX.
- **Segredos:** **nunca** versionar arquivos `.pfx`, senhas ou `cacerts` privados. Atualmente a senha do certificado trafega em `String` em objetos `@Data` (risco de exposição via `toString()`). Ver irregularidades críticas na seção 13.
- JWT / `@PreAuthorize` / escopo de empresa: N/A (a API chamadora seleciona o certificado da empresa).

## 6. Kafka
N/A.

## 7. Persistência
N/A (leitura apenas de arquivos locais de certificado `.pfx` e truststore `.jks`).

## 8. API
N/A (sem endpoints HTTP expostos; atua apenas como cliente HTTPS/SOAP).

## 9. Regras de negócio
- Suporte a SOAP 1.1 (`text/xml`) e SOAP 1.2 (`application/soap+xml; charset=utf-8`), com header opcional `SOAPAction` e timeouts fixos de 60s (`socketTimeout` e `connectTimeout`).
- `XmlJaxbHandler.convertString()` ajusta namespaces específicos do leiaute NF-e (`http://www.portalfiscal.inf.br/nfe` e `xmldsig#`).
- `XmlJaxbHandler.removeSpecialChars()` remove acentos/diacríticos (NFD) para conformidade com textos enviados à SEFAZ.

## 10. Configuração
| Variável / Propriedade | Default | Uso |
|---|---|---|
| `CERTIFICATE_PATH` (env) | `./../environment/cert/` (em `TlsSecurityConfigurator`) / `./environment/cert/` (em `application.yml`) | Diretório base de busca dos arquivos `.pfx` e `cacerts_nfe.jks` |
| `app.directory.path` | `${CERTIFICATE_PATH:./environment/cert/}` | Definido em `application.yml` (não injetado nas classes Java) |
| `spring.application.name` | `opt-http-secure-client` | Nome da aplicação no `application.yml` |

Defaults internos em `TlsSecurityConfigurator`: `cacerts = "cacerts_nfe.jks"`, `keyStoreType = "PKCS12"`, `type = "JKS"`, `trustStorePass = "changeit"`.

## 11. Build, execução e testes
```bash
mvn clean install
```
Requer JDK 25 e Maven. Biblioteca não executável (`spring-boot-maven-plugin` configurado com `<skip>true</skip>`). Possui apenas `OptHttpSecureClientApplicationTests` (`contextLoads`). Build não executado durante esta documentação.

## 12. Estado atual e pendências
- Implementado: cliente HTTPS/SOAP mTLS, configurador TLS/BouncyCastle, assinador XMLDSig NF-e e handler JAXB/AXIOM.
- Pendente: corrigir validação TLS/hostname, remover mutação global de `SSLContext`/`System.setProperty`, migrar dependências HTTP legadas, adicionar proteção contra XXE, proteger senhas contra vazamento em logs e criar testes unitários reais.

## 13. Irregularidades conhecidas
| # | Severidade | Local | Problema | Correção sugerida | Status |
|---|---|---|---|---|---|
| 1 | **Crítica** | `ClientHttpsSecurity.setupTlsSocketFactory` / `invokeClient*` | `TrustStrategy (cert, authType) -> true` + `NoopHostnameVerifier.INSTANCE` desabilitam validação de hostname e tornam a checagem `isTrusted` inócua (risco de MITM) | Validar cadeia ICP-Brasil/SEFAZ no truststore e remover `NoopHostnameVerifier` | aberto |
| 2 | **Alta** | `ClientHttpsSecurityCommons.sslContextFactory` e `TlsSecurityConfigurator.setupSslCertificates` | `SSLContext.setDefault(sslContext)` e `System.setProperty("javax.net.ssl.*", ...)` alteram estado **global da JVM** (vazamento/mistura de certificados entre empresas em ambiente multi-tenant), habilitam `allowUnsafeRenegotiation=true` e ligam `javax.net.debug=all` | Criar `SSLContext` isolado por empresa (com cache seguro), sem mutar `SSLContext.setDefault` nem `System.setProperty` | aberto |
| 3 | **Alta** | `ClientHttpsSecurity.invokeClientPost/Get` | Sempre anexa `?wsdl` à URL (inclusive em POST SOAP); GET envia `Content-type`/`SOAPAction`; `CloseableHttpResponse` não é fechado (`try-with-resources`); sem retry | Remover `?wsdl` do POST; fechar `CloseableHttpResponse`; tornar timeouts configuráveis | aberto |
| 4 | **Alta** | `ClientHttpsSecurity.requestAndExtractXmlTag` / `handlerExecption` | `nodeList.item(0)` sem verificação de nulo → NPE em SOAP Fault ou tag ausente; `handlerExecption` aceita HTTP `422` como sucesso | Validar `NodeList` e lançar `ClientSecurityException` com o corpo da resposta; tratar 422 explicitamente | aberto |
| 5 | **Média** | `ClientHttpsSecurity.buildDocument` e `NFeXmlSigner.parseXml` | `DocumentBuilderFactory` sem proteção contra DTD/entidades externas (**XXE**); `buildDocument` executa `Transformer` e descarta o `StringWriter`; `NFeXmlSigner` seta `org.jcp.xml.dsig.secureValidation=false` globalmente | Habilitar `disallow-doctype-decl` e features anti-XXE; remover transformação morta | aberto |
| 6 | **Média** | `NFeXmlSigner` e `TlsSecurityConfigurator` | `@Data` gera `toString()` incluindo `pfxPassword`, `privateKey` e `trustStorePass` (risco de vazamento em logs); senha trafega como `String` sem cofre | Usar `@ToString.Exclude` (ou `char[]`); integrar com cofre de segredos | aberto |
| 7 | **Média** | `XmlJaxbHandler` | `convertString()` ajusta namespaces com `String.replace` frágil; `transformNodeToXmlString` substitui `\|` por espaço silenciosamente; `JAXBContext.newInstance` recriado a cada chamada | Usar `NamespacePrefixMapper` e cachear `JAXBContext` | aberto |
| 8 | **Média** | `pom.xml` | Dependências legadas com CVEs conhecidas (`commons-httpclient` 3.1, Axis2 1.8.2, `xercesImpl` 2.12.2); `application.yml` define `app.directory.path` diferente do fallback de `TlsSecurityConfigurator` | Migrar para `java.net.http` / HttpClient 5; alinhar configuração de path | aberto |
| 9 | **Baixa** | Geral / Testes | Pacote `br.com.opt.*` diverge do padrão `br.com.optimus.*`; sem `.gitignore` explícito para `environment/cert/` e `*.pfx`; apenas teste `contextLoads` | Garantir `.pfx`/`.jks` no `.gitignore`; criar testes unitários | aberto |

## 14. Histórico/decisões e glossário
- Decisão: isolar a camada criptográfica/mTLS e assinatura XML da NF-e em biblioteca dedicada, consumida pelo `opt-commerce-api`.
- Glossário: **mTLS** = TLS mútuo com autenticação via certificado do cliente (A1); **PFX/PKCS12** = arquivo de certificado digital A1 contendo chave privada e cadeia X.509; **XMLDSig** = padrão W3C de assinatura digital em XML exigido pela SEFAZ; **SEFAZ** = Secretaria da Fazenda (webservices SOAP de autorização/consulta de NF-e).
