package kz.ncanode.unit.util

import groovy.transform.CompileStatic
import kz.ncanode.util.Util
import spock.lang.Specification

import java.nio.charset.StandardCharsets

class UtilFindAllUrlsTest extends Specification {

    def "findAllUrls extracts http and https URLs case-insensitively"() {
        given:
        def text = "CA: http://root.gov.kz/cert/root.cer CRL: HTTP://crl.pki.gov.kz/nca_gost2022.crl OCSP: https://ocsp.pki.gov.kz/ TSP: HTTPS://tsp.pki.gov.kz:80/"

        expect:
        Util.findAllUrls(text) == [
            "http://root.gov.kz/cert/root.cer",
            "HTTP://crl.pki.gov.kz/nca_gost2022.crl",
            "https://ocsp.pki.gov.kz/",
            "HTTPS://tsp.pki.gov.kz:80/",
        ]
    }

    def "findAllUrls returns empty list when no URLs are present"() {
        expect:
        Util.findAllUrls("ftp://files.example.kz/test.bin plain text") == []
    }

    @CompileStatic
    private static int runUrlScanWorkload(String xadesXml) {
        int total = 0
        for (int i = 0; i < 15_000; i++) {
            total += Util.findAllUrls(xadesXml).size()
        }
        return total
    }

    def "findAllUrls bulk XAdES XML URL scan"() {
        given:
        def xadesXml = new String(
            getClass().getResourceAsStream("/xades/xades-test-signed-lta.xml").readAllBytes(),
            StandardCharsets.UTF_8
        )

        expect:
        runUrlScanWorkload(xadesXml) > 0
    }
}
