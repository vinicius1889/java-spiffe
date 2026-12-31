package io.spiffe.workloadapi;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.exception.WitSvidException;
import io.spiffe.svid.witsvid.WitSvidWithKey;
import io.spiffe.workloadapi.grpc.Workload;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Collections;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class GrpcConversionUtilsWitSvidTest {

    private static final String MY_SERVICE = "spiffe://example.org/myservice";

    private static ECKey workloadKey;
    private static String token;

    @BeforeAll
    static void createToken() throws Exception {
        workloadKey = new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.ES256).generate();
        ECKey authority = new ECKeyGenerator(Curve.P_256).keyID("authority").generate();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("wit+jwt")).keyID("authority").build(),
                new JWTClaimsSet.Builder()
                        .subject(MY_SERVICE)
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .claim("cnf", Collections.singletonMap("jwk", workloadKey.toPublicJWK().toJSONObject()))
                        .build());
        jwt.sign(new ECDSASigner(authority));
        token = jwt.serialize();
    }

    @Test
    void convertsTheTokenTheKeyAndTheHint() throws Exception {
        WitSvidWithKey svid = GrpcConversionUtils.toWitSvidWithKey(response(MY_SERVICE));

        assertEquals(token, svid.getWitSvid().getToken());
        assertEquals(workloadKey.toECPrivateKey(), svid.getPrivateKey());
        assertEquals("internal", svid.getHint());
    }

    @Test
    void rejectsASpiffeIdThatIsNotTheOneInTheToken() {
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> GrpcConversionUtils.toWitSvidWithKey(response("spiffe://example.org/billing")));

        assertEquals("SPIFFE ID in WITSVIDResponse (spiffe://example.org/billing) does not match SPIFFE ID in the "
                + "WIT-SVID (spiffe://example.org/myservice)", e.getMessage());
    }

    @Test
    void rejectsAnEmptyResponse() {
        assertThrows(WitSvidException.class,
                () -> GrpcConversionUtils.toWitSvidWithKey(Workload.WITSVID.getDefaultInstance()));
    }

    private static Workload.WITSVID response(String spiffeId) {
        return Workload.WITSVID.newBuilder()
                .setSpiffeId(spiffeId)
                .setWitSvid(token)
                .setWitSvidKey(workloadKey.toJSONString())
                .setHint("internal")
                .build();
    }
}
