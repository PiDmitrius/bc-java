package org.bouncycastle.tls.crypto.impl.jcajce;

import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.TlsUtils;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

public class JceTlsGostBlockCipherImpl extends JceBlockCipherImpl
{
    private JceTlsSecretKey baseKey;
    private byte[] cipherIv;
    private long cipherIvLongBE = 0;
    private long seqNo = 0;

    public JceTlsGostBlockCipherImpl(JcaTlsCrypto crypto, Cipher cipher, String algorithm, int keySize, boolean isEncrypting) throws GeneralSecurityException
    {
        super(crypto, cipher, algorithm, keySize, isEncrypting);
    }

    @Override
    public void setKey(byte[] key, int keyOff, int keyLen) {}

    @Override
    public void init(byte[] iv, int ivOff, int ivLen)
    {
        if (cipherIv != null)
        {
            throw new IllegalStateException("IV is already set.");
        }
        byte[] tmpIv = TlsUtils.copyOfRangeExact(iv, ivOff, ivOff + ivLen);
        if (tmpIv.length != 8)
        {
            throw new IllegalStateException("Invalid IV length: " + tmpIv.length);
        }
        cipherIv = tmpIv;
        cipherIvLongBE = TlsUtils.byteArrayToLongBE(tmpIv, 0);
   }

    public void setBaseKey(JceTlsSecretKey secretKey)
    {
        this.baseKey = secretKey;
    }

    private void reKeying(long seqNo, ProtocolVersion recordVersion) throws GeneralSecurityException
    {
        try
        {
            String algorithm = "GOST3412_2015_K";
            SecretKeyFactory secretKeyFactory = crypto.getHelper().createSecretKeyFactory(algorithm + "_TLS_DERIVED_CIPHER_KEY");
            SecretKey key = baseKey.deriveRecordKey(secretKeyFactory, seqNo); // the sequence number in case of TLS or (epoch|sequenceNumber) in case of DTLS
            if (seqNo != this.seqNo)
            {
                if (recordVersion.isDTLS())
                {
                    cipherIv = TlsUtils.longToByteArrayBE(cipherIvLongBE + seqNo); // increase IV by (sequenceNumber|epoch) per record
                }
                else
                {
                    TlsUtils.increaseBlockByOneBE(cipherIv, cipherIv.length - 1); // increase IV by 1 per record
                }
            }
            cipher.init(cipherMode, key, new IvParameterSpec(cipherIv));
            this.seqNo = seqNo;
        }
        catch (NoSuchAlgorithmException|NoSuchProviderException e)
        {
            throw new GeneralSecurityException(e);
        }
    }

    @Override
    public int doFinal(long seqNo, ProtocolVersion recordVersion, byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset)
    {
        try
        {
            reKeying(seqNo, recordVersion);
            return super.doFinal(input, inputOffset, inputLength, output, outputOffset);
        }
        catch (GeneralSecurityException e)
        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

}
