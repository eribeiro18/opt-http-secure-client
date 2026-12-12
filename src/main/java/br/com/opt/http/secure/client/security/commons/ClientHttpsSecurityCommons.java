package br.com.opt.http.secure.client.security.commons;

import javax.net.ssl.*;

import br.com.opt.http.secure.client.security.TlsSecurityConfigurator;
import br.com.opt.http.secure.client.security.exception.ClientSecurityException;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.concurrent.ConcurrentHashMap;

public abstract class ClientHttpsSecurityCommons extends TlsSecurityConfigurator {

    private static final ConcurrentHashMap<String, SSLContext> SSL_CONTEXT_CACHE = new ConcurrentHashMap<>();

    protected String url;
    protected String envelope;
    protected String soapAction;
    protected boolean soap12;
    protected String httpVerb;

    private KeyStore trustStore;
    private KeyStore keyStore;
    private KeyStore.PrivateKeyEntry pkEntry;
    private X509Certificate[] certificate;

    protected String resolveCertPath() {
        if (pfxFilePath == null) {
            throw new IllegalArgumentException("pfxFilePath não informado.");
        }
        File direct = new File(pfxFilePath);
        if (direct.isAbsolute() || direct.exists()) {
            return pfxFilePath;
        }
        return new File(this.prefixPath, pfxFilePath).getPath();
    }

    public X509Certificate[] loadPfxCertificate() throws ClientSecurityException {
        String cert = resolveCertPath();
        try (InputStream inputStream = new FileInputStream(cert)) {
            KeyStore ks = KeyStore.getInstance(keyStoreType);
            ks.load(inputStream, this.pfxPassword.toCharArray());
            Enumeration<String> aliasesEnum = ks.aliases();
            while (aliasesEnum.hasMoreElements()) {
                String alias = aliasesEnum.nextElement();
                if (ks.isKeyEntry(alias)) {
                    this.pkEntry = (KeyStore.PrivateKeyEntry) ks.getEntry(
                            alias, new KeyStore.PasswordProtection(pfxPassword.toCharArray())
                    );
                    break;
                }
            }
            if (this.pkEntry == null) {
                throw new ClientSecurityException("Nenhuma chave privada encontrada no certificado: " + cert);
            }
            this.certificate = (X509Certificate[]) pkEntry.getCertificateChain();
            return this.certificate;
        } catch (IOException | CertificateException | KeyStoreException | NoSuchAlgorithmException | UnrecoverableEntryException ex) {
            throw new ClientSecurityException(String.format(
                    "Erro ao acessar o KeyStore - pfx: [Excecao] = %s, [error] = %s",
                    ex.getClass().getName(), ex.getMessage()), ex);
        }
    }

    private void loadKeyStore() throws ClientSecurityException {
        if (pfxPassword != null) {
            String cert = resolveCertPath();
            try (FileInputStream fis = new FileInputStream(cert)) {
                keyStore = KeyStore.getInstance(keyStoreType);
                keyStore.load(fis, pfxPassword.toCharArray());
            } catch (CertificateException | NoSuchAlgorithmException | IOException | KeyStoreException ex) {
                throw new ClientSecurityException(String.format(
                        "Erro ao carregar o KeyStore: [Excecao] = %s, [error] = %s",
                        ex.getClass().getName(), ex.getMessage()), ex);
            }
        }
    }

    private KeyManagerFactory configKeyManagerFactory() throws ClientSecurityException {
        loadTrustStoreIfAvailable();
        try {
            KeyManagerFactory keyFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyFactory.init(keyStore, this.pfxPassword.toCharArray());
            return keyFactory;
        } catch (UnrecoverableKeyException | NoSuchAlgorithmException | KeyStoreException ex) {
            throw new ClientSecurityException(String.format(
                    "Erro ao acessar a chave no KeyStore: [Excecao] = %s, [Error] = %s",
                    ex.getClass().getName(), ex.getMessage()), ex);
        }
    }

    private void loadTrustStoreIfAvailable() throws ClientSecurityException {
        File trustFile = new File(this.prefixPath, cacerts);
        if (!trustFile.exists()) {
            trustStore = null;
            return;
        }
        try (FileInputStream fisTrustStore = new FileInputStream(trustFile)) {
            trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(fisTrustStore, trustStorePass.toCharArray());
        } catch (IOException | CertificateException | NoSuchAlgorithmException | KeyStoreException ex) {
            throw new ClientSecurityException(String.format(
                    "Erro ao carregar o TrustStore: [Excecao] = %s, [error] = %s",
                    ex.getClass().getName(), ex.getMessage()), ex);
        }
    }

    public SSLContext sslContextFactory(String sslContextTier) throws ClientSecurityException {
        String certPath = resolveCertPath();
        long lastModified = new File(certPath).lastModified();
        String cacheKey = sslContextTier + "|" + certPath + "|" + lastModified;

        SSLContext cached = SSL_CONTEXT_CACHE.get(cacheKey);
        if (cached != null) {
            this.sslContext = cached;
            return cached;
        }

        try {
            this.loadKeyStore();
            KeyManager[] keyManagers = this.configKeyManagerFactory().getKeyManagers();
            TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(trustStore);
            TrustManager[] trustManagers = trustManagerFactory.getTrustManagers();

            SSLContext context = SSLContext.getInstance(sslContextTier);
            context.init(keyManagers, trustManagers, null);
            SSL_CONTEXT_CACHE.put(cacheKey, context);
            this.sslContext = context;
            return context;
        } catch (KeyStoreException | NoSuchAlgorithmException | KeyManagementException ex) {
            throw new ClientSecurityException(ex.getMessage(), ex);
        }
    }
}
