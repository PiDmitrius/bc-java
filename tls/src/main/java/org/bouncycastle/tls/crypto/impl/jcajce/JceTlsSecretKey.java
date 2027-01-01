package org.bouncycastle.tls.crypto.impl.jcajce;

import org.bouncycastle.tls.ExporterLabel;
import org.bouncycastle.tls.SecurityParameters;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.TlsSecret;
import org.bouncycastle.tls.crypto.impl.AbstractTlsCrypto;
import org.bouncycastle.tls.crypto.impl.AbstractTlsSecretKey;

import org.bouncycastle.util.Strings;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

public class JceTlsSecretKey
    extends AbstractTlsSecretKey
{

    /*
     * RFC 9189 8.1. C_1, C_2 and C_3 of TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC
     */
    private static final long C_1 = 0xFFFFFFFF00000000L;
    private static final long C_2 = 0xFFFFFFFFFFF80000L;
    private static final long C_3 = 0xFFFFFFFFFFFFFFC0L;
    private static final long NO_RANGE = -1L;

    protected final JcaTlsCrypto crypto;

    private long recordRange = NO_RANGE;

    public JceTlsSecretKey(JcaTlsCrypto crypto, SecretKey key)
    {
        super(key);

        this.crypto = crypto;
    }

    public JceTlsSecretKey(JceTlsSecretKey src)
    {
        super(copy(src));

        this.crypto = src.crypto;
    }

    private static SecretKey copy(JceTlsSecretKey src)
    {
        try
        {
            SecretKeyFactory secretKeyFactory = src.crypto.getHelper().createSecretKeyFactory("MASTER_DUPLICATE_KEY");
            return secretKeyFactory.translateKey(src.getSecretKey());
        }
        catch (NoSuchAlgorithmException|NoSuchProviderException|InvalidKeyException e)
        {
            throw new RuntimeException(e);
        }
    }

    @Override
    protected AbstractTlsCrypto getCrypto()
    {
        return crypto;
    }

    public SecretKey getSecretKey()
    {
        return secretKey;
    }

    @Override
    public synchronized TlsSecret deriveUsingPRF(int prfAlgorithm, String label, byte[] seed, int length)
    {
        switch (label)
        {
            case ExporterLabel.key_expansion:
            {
                // If call is from TlsImplUtils#calculateKeyBlock do nothing: keys are already created earlier in generateKeyForTls().
                return new JceTlsSecret(crypto, new byte[length]);
            }
            case ExporterLabel.client_finished:
            case ExporterLabel.server_finished:
            {
                // If call is from TlsUtils#calculateVerifyData calculate finished message.
                try
                {
                    String algorithm = "GOST3412_2015_K";
                    SecretKeyFactory secretKeyFactory = crypto.getHelper().createSecretKeyFactory(algorithm + "_MASTER_KEY");
                    secretKeyFactory.generateSecret(new SecretKeySpec(seed, "SEED")); // 1: pass the seed
                    secretKeyFactory.generateSecret(new SecretKeySpec(Strings.toByteArray(label), "LABEL")); // 2: pass the label
                    SecretKeySpec verifyDataSpec = (SecretKeySpec) secretKeyFactory.getKeySpec(secretKey, SecretKeySpec.class); // 3. require computing of verify data
                    return new JceTlsSecret(crypto, verifyDataSpec.getEncoded());
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e);
                }
            }
            case ExporterLabel.master_secret:
            case ExporterLabel.extended_master_secret:
            {
                try
                {
                    boolean isEms = label.equalsIgnoreCase(ExporterLabel.extended_master_secret);
                    String algorithm = "GOST3412_2015_K";
                    SecretKeyFactory secretKeyFactory = crypto.getHelper().createSecretKeyFactory(algorithm + "_MASTER_KEY");
                    secretKeyFactory.generateSecret(new SecretKeySpec(seed, isEms ? "HASH" : "SEED")); // 1: pass the hash (means EMS) or seed
                    SecretKey masterSecret = secretKeyFactory.translateKey(secretKey); // 2: create an extended-master-secret from the pre-master-secret
                    return new JceTlsSecretKey(crypto, masterSecret);
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e);
                }
            }
            case ExporterLabel.dtls_srtp:
            {
                if (seed.length != 64)
                {
                    throw new IllegalArgumentException("DTLS-SRTP exporter seed must contain both randoms.");
                }
                try
                {
                    String algorithm = "GOST3412_2015_K";
                    SecretKeyFactory secretKeyFactory = crypto.getHelper().createSecretKeyFactory(algorithm + "_SRTP_MATERIAL");
                    secretKeyFactory.generateSecret(new SecretKeySpec(seed, "SEED")); // 1: pass the seed
                    secretKeyFactory.generateSecret(new SecretKeySpec(Strings.toByteArray(label), "LABEL")); // 2: pass the label
                    secretKeyFactory.generateSecret(new SecretKeySpec(TlsUtils.intToByteArray(length), "SRTP_MATERIAL_LENGTH")); // 3: pass the length of expected material
                    SecretKeySpec materialSpec = (SecretKeySpec) secretKeyFactory.getKeySpec(secretKey, SecretKeySpec.class); // 4. require material for srtp
                    byte[] material = materialSpec.getEncoded();
                    if (material == null || material.length != length)
                    {
                        throw new IllegalStateException("Unexpected exporter length.");
                    }
                    return new JceTlsSecret(crypto, material);
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e);
                }
            }
            default:
            {
                throw new RuntimeException("Invalid label " + label);
            }
        }
    }

    public synchronized JceTlsSecretKey generateKeyForTls(TlsCryptoParameters cryptoParams, boolean isCipher, boolean isWrite, byte[] iv)
    {
        boolean isServer = cryptoParams.isServer();
        SecurityParameters securityParameters = cryptoParams.getSecurityParametersHandshake();
        byte[] clientRnd = securityParameters.getClientRandom();
        byte[] serverRnd = securityParameters.getServerRandom();
        byte[] seed = TlsUtils.concat(clientRnd, serverRnd);
        try
        {
            String keyAlgorithm = "GOST3412_2015_K" + (isCipher ? "_TLS_CIPHER_KEY" : "_TLS_MAC_KEY");
            SecretKeyFactory secretKeyFactory = crypto.getHelper().createSecretKeyFactory(keyAlgorithm);
            secretKeyFactory.generateSecret(new SecretKeySpec(seed, "SEED")); // 1: pass the seed
            secretKeyFactory.generateSecret(new SecretKeySpec(new byte[] { (byte)(isServer ? 1 : 0) }, "SERVER")); // 2: pseudo-boolean: is for server
            secretKeyFactory.generateSecret(new SecretKeySpec(new byte[] { (byte)(isWrite ? 1 : 0) }, "WRITE")); // 3: pseudo-boolean: is for write
            SecretKey generatedKey = secretKeyFactory.translateKey(secretKey); // 5: create base key from master-secret
            if (isCipher)
            {
                SecretKeySpec ivSpec = (SecretKeySpec) secretKeyFactory.getKeySpec(generatedKey, SecretKeySpec.class); // 6: require an IV for cipher
                System.arraycopy(ivSpec.getEncoded(), 0, iv, 0, ivSpec.getEncoded().length);
            }
            return new JceTlsSecretKey(crypto, generatedKey);
        }
        catch (Exception e)
        {
            throw new RuntimeException(e);
        }
    }

    /**
     * Derive the key of a record from this base key (RFC 9189 8.1, TLSTREE).
     * <p>
     * The provider keeps the three levels of the tree in the base key and renews a level only for the first number of
     * its range. DTLS records may be lost, reordered or forged, so a number from another range than the previous one
     * has to be preceded by the first numbers of its ranges.
     * </p>
     *
     * @param seqNo the sequence number, preceded by the epoch in case of DTLS
     */
    synchronized SecretKey deriveRecordKey(SecretKeyFactory secretKeyFactory, long seqNo) throws GeneralSecurityException
    {
        long range = seqNo & C_3;
        if (range != recordRange)
        {
            recordRange = NO_RANGE;
            translateRecordKey(secretKeyFactory, seqNo & C_1);
            translateRecordKey(secretKeyFactory, seqNo & C_2);
            translateRecordKey(secretKeyFactory, range);
            recordRange = range;
        }
        return translateRecordKey(secretKeyFactory, seqNo);
    }

    private SecretKey translateRecordKey(SecretKeyFactory secretKeyFactory, long seqNo) throws GeneralSecurityException
    {
        secretKeyFactory.generateSecret(new SecretKeySpec(TlsUtils.longToByteArray(seqNo), "SEQ_NO")); // 1. pass the sequence number
        return secretKeyFactory.translateKey(secretKey); // 2. derive a new key from the key tree
    }

    @Override
    public synchronized TlsSecret hkdfExpand(int cryptoHashAlgorithm, byte[] info, int length)
    {
        return null;
    }

    @Override
    public synchronized TlsSecret hkdfExtract(int cryptoHashAlgorithm, TlsSecret ikm)
    {
        return null;
    }

}
