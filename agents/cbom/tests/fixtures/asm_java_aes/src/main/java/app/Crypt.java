package app;

import javax.crypto.Cipher;

public final class Crypt {
    static Cipher make() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
}
