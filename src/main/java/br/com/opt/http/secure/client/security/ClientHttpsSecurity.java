package br.com.opt.http.secure.client.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import javax.net.ssl.SSLContext;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.apache.http.HttpEntity;
import org.apache.http.HttpStatus;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.config.Registry;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.impl.conn.BasicHttpClientConnectionManager;
import org.apache.http.message.BasicHeader;
import org.apache.http.util.EntityUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import br.com.opt.http.secure.client.security.commons.ClientHttpsSecurityCommons;
import br.com.opt.http.secure.client.security.exception.ClientSecurityException;
import br.com.opt.http.secure.client.security.util.XmlJaxbHandler;

public class ClientHttpsSecurity extends ClientHttpsSecurityCommons {

    private static final int DEFAULT_TIMEOUT_MS = 60000;

    public ClientHttpsSecurity(String pfxFilePath, String pfxPassword, String url, String envelope, String soapAction, boolean soap12, String httpVerb) {
        super.url = url;
        super.envelope = envelope;
        super.soapAction = soapAction;
        super.soap12 = soap12;
        super.pfxFilePath = pfxFilePath;
        super.pfxPassword = pfxPassword;
        super.httpVerb = httpVerb;
    }

    public ClientHttpsSecurity(String filePfx, String passPfx, String url) {
        super.url = url;
        super.pfxFilePath = filePfx;
        super.pfxPassword = passPfx;
    }

    private RequestConfig applyConfigRequest() {
        return RequestConfig.custom()
                .setSocketTimeout(DEFAULT_TIMEOUT_MS)
                .setConnectTimeout(DEFAULT_TIMEOUT_MS)
                .setConnectionRequestTimeout(DEFAULT_TIMEOUT_MS)
                .build();
    }

    public Registry<ConnectionSocketFactory> setupTlsSocketFactory() throws ClientSecurityException {
        SSLContext sslContext = this.sslContextFactory("TLSv1.2");
        SSLConnectionSocketFactory sslSocketFactory = new SSLConnectionSocketFactory(
                sslContext,
                new String[]{"TLSv1.2", "TLSv1.3"},
                null,
                new DefaultHostnameVerifier()
        );
        return RegistryBuilder.<ConnectionSocketFactory>create()
                .register("https", sslSocketFactory)
                .build();
    }

    private BasicHeader buildBasicHeaderContentType() {
        if (soap12) {
            return new BasicHeader("Content-type", "application/soap+xml; charset=utf-8");
        }
        return new BasicHeader("Content-type", "text/xml; charset=utf-8");
    }

    private Document invokeClientPost() throws ClientSecurityException {
        try (BasicHttpClientConnectionManager connectionManager = new BasicHttpClientConnectionManager(this.setupTlsSocketFactory());
             CloseableHttpClient httpClient = HttpClientBuilder.create()
                     .setDefaultRequestConfig(this.applyConfigRequest())
                     .setConnectionManager(connectionManager)
                     .build()) {
            HttpPost httpPost = new HttpPost(url);
            httpPost.setEntity(new StringEntity(envelope, StandardCharsets.UTF_8));
            httpPost.addHeader(buildBasicHeaderContentType());
            if (soapAction != null && !soapAction.isBlank()) {
                httpPost.addHeader("SOAPAction", soapAction);
            }
            try (CloseableHttpResponse response = httpClient.execute(httpPost)) {
                handleHttpErrors(response);
                HttpEntity entity = response.getEntity();
                return buildDocument(entity);
            }
        } catch (IOException | UnsupportedOperationException | SAXException | ParserConfigurationException ex) {
            throw new ClientSecurityException(
                    String.format("Error sending data via POST. URL = [%s], Error = [%s]", url, ex.getMessage()),
                    ex
            );
        }
    }

    private Document invokeClientGet() throws ClientSecurityException {
        try (BasicHttpClientConnectionManager connectionManager = new BasicHttpClientConnectionManager(this.setupTlsSocketFactory());
             CloseableHttpClient httpClient = HttpClientBuilder.create()
                     .setDefaultRequestConfig(this.applyConfigRequest())
                     .setConnectionManager(connectionManager)
                     .build()) {
            HttpGet httpGet = new HttpGet(url);
            try (CloseableHttpResponse response = httpClient.execute(httpGet)) {
                handleHttpErrors(response);
                HttpEntity entity = response.getEntity();
                return buildDocument(entity);
            }
        } catch (IOException | UnsupportedOperationException | SAXException | ParserConfigurationException ex) {
            throw new ClientSecurityException(
                    String.format("Error sending data via GET. URL = [%s], Error = [%s]", url, ex.getMessage()),
                    ex
            );
        }
    }

    private void handleHttpErrors(CloseableHttpResponse response) throws ClientSecurityException {
        int statusCode = response.getStatusLine().getStatusCode();
        String statusDescription = response.getStatusLine().getReasonPhrase();
        if (statusCode != HttpStatus.SC_OK && statusCode != HttpStatus.SC_CREATED) {
            String body = "";
            try {
                if (response.getEntity() != null) {
                    body = EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
                }
            } catch (IOException ignored) {
            }
            throw new ClientSecurityException(
                    "HTTP error from SEFAZ: code=" + statusCode + ", description=" + statusDescription
                            + (body.isBlank() ? "" : ", body=" + body)
            );
        }
    }

    private Document buildDocument(HttpEntity entity) throws SAXException, IOException, ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(entity.getContent());
    }

    public String requestAndExtractXmlTag(String tag) throws ClientSecurityException {
        Document doc = switch (httpVerb) {
            case "GET" -> this.invokeClientGet();
            case "POST" -> this.invokeClientPost();
            default -> throw new IllegalArgumentException("HTTP verb not implemented: " + httpVerb);
        };
        NodeList nodeList = doc.getElementsByTagName(tag);
        if (nodeList == null || nodeList.getLength() == 0 || nodeList.item(0) == null) {
            NodeList faults = doc.getElementsByTagName("faultstring");
            String faultDetail = (faults != null && faults.getLength() > 0 && faults.item(0) != null)
                    ? faults.item(0).getTextContent()
                    : "Tag '" + tag + "' não encontrada na resposta SOAP.";
            throw new ClientSecurityException("Resposta SOAP inválida da SEFAZ: " + faultDetail);
        }
        Node targetNode = nodeList.item(0).getFirstChild();
        if (targetNode == null) {
            targetNode = nodeList.item(0);
        }
        return XmlJaxbHandler.builder().build().transformNodeToXmlString(targetNode);
    }
}
