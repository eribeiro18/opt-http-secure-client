# opt-http-secure-client

Lib de comunicação **mTLS/SOAP com a SEFAZ** e assinatura XML de NF-e. Consumida pelo módulo `nfe` do `opt-commerce-api`. Usa certificado A1 (`.pfx`).

## Componentes
- `ClientHttpsSecurity`: cliente Apache HttpClient (GET/POST SOAP 1.1/1.2) com o PFX como keystore; `requestAndExtractXmlTag(tag)` devolve o conteúdo da tag da resposta.
- `ClientHttpsSecurityCommons` / `TlsSecurityConfigurator`: carga do KeyStore, `SSLContext`, BouncyCastle.
- `NFeXmlSigner`: assinatura XMLDSig (enveloped) de uma tag (`infNFe`, eventos etc.).
- `XmlJaxbHandler`: marshalling/unmarshalling JAXB e ajustes de namespace por `replace` em string.
- Config: `app.directory.path=${CERTIFICATE_PATH:./environment/cert/}`.

## Irregularidades encontradas
| Sev. | Onde | Problema | Sugestão |
|---|---|---|---|
| **Crítica** | `ClientHttpsSecurity.setupTlsSocketFactory` | `TrustStrategy (cert, authType) -> true` (nunca falha) + `NoopHostnameVerifier` → **sem validação da cadeia/hostname da SEFAZ** (MITM). A checagem "isTrusted" é inócua. | Truststore com a cadeia ICP-Brasil/SEFAZ; remover Noop verifier. |
| Alta | `ClientHttpsSecurityCommons.sslContextFactory` | `SSLContext.setDefault(sslContext)` altera o SSL **global da JVM**: o certificado de uma empresa vaza para outras chamadas HTTPS e há risco de mistura entre empresas (multi-tenant). | Não setar default; um contexto por requisição, com cache por empresa. |
| Alta | `invokeClientPost/Get` | Sempre acrescenta `?wsdl` à URL do POST (SEFAZ não espera isso em chamadas de serviço); GET com `Content-type`/SOAPAction; `CloseableHttpResponse` não é fechado; sem retry. | Remover `?wsdl` no POST; fechar response; timeouts configuráveis. |
| Alta | `requestAndExtractXmlTag` | `nodeList.item(0)` sem null check → NPE quando a SEFAZ devolve fault/outra tag. `handlerExecption` aceita 422 como sucesso. | Validar e lançar `ClientSecurityException` com o corpo. |
| Média | `buildDocument` | `DocumentBuilderFactory` sem desabilitar DTD/external entities (**XXE**) e transformação feita e descartada. | `setFeature(disallow-doctype-decl)`. |
| Média | `NFeXmlSigner` | Senha do PFX como `String` em `@Data` (toString/log expõe senha e chave); senha passada por parâmetro, sem integração com cofre. Usa SHA-1/RSA-SHA1 (exigido hoje pelo leiaute NF-e, mas conferir). | `@ToString.Exclude`; cofre de segredos. |
| Média | `XmlJaxbHandler.convertString` | Correção de namespaces com `String.replace` frágil; `transformNodeToXmlString` troca `\|` por espaço silenciosamente. | Configurar `NamespacePrefixMapper`. |
| Média | pom | Dependências legadas (Axis2, `commons-httpclient` 3.x, `xercesImpl`, `activation`) → vulnerabilidades conhecidas; é app Spring Boot (`spring-boot-maven-plugin`) mas usado como lib. | Migrar para `java.net.http`/HttpClient 5; empacotar como lib. |
| Baixa | Testes | Apenas `contextLoads`; README de 2 linhas; sem `.gitignore` explícito para `environment/cert`. | Garantir que `.pfx` nunca seja versionado. |
