package br.com.opt.http.secure.client.security;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

import javax.net.ssl.SSLContext;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import br.com.opt.http.secure.client.security.exception.ClientSecurityException;

import java.io.File;
import java.security.NoSuchAlgorithmException;
import java.security.Security;

@Builder
@Data
@AllArgsConstructor
@NoArgsConstructor
public class TlsSecurityConfigurator {

    protected SSLContext sslContext;
    protected String pfxFilePath;

    @ToString.Exclude
    protected String pfxPassword;

    @Builder.Default
    protected String prefixPath = (System.getenv("CERTIFICATE_PATH") != null ? System.getenv("CERTIFICATE_PATH") :
            "." + File.separator + ".." + File.separator + "environment" + File.separator + "cert" + File.separator);

    @Builder.Default
    protected String cacerts = "cacerts_nfe.jks";

    @Builder.Default
    protected String keyStoreType = "PKCS12";

    @Builder.Default
    protected String type = "JKS";

    @ToString.Exclude
    @Builder.Default
    protected String trustStorePass = System.getenv("TRUSTSTORE_PASSWORD") != null
            ? System.getenv("TRUSTSTORE_PASSWORD")
            : "changeit";

    public void setupSslCertificates() throws ClientSecurityException {
        try {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.addProvider(new BouncyCastleProvider());
            }
            SSLContext.getInstance("TLSv1.2");
        } catch (NoSuchAlgorithmException ex) {
            throw new ClientSecurityException(String.format(
                    "Erro ao configurar o algoritmo criptográfico: [Excecao] = %s, [Erro] = %s",
                    ex.getClass().getName(), ex.getMessage()), ex);
        }
    }
}
