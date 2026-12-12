import java.security.*;
import javax.crypto.*;

public class TokenService {
    public KeyPair keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    public Cipher legacy() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
