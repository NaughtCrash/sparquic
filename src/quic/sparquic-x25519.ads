pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC pure-SPARK cryptography:
--  RFC 7748 X25519 (Curve25519) Elliptic-Curve Diffie-Hellman Key Exchange.
--  Constant-time Montgomery ladder over GF(2^255 - 19).
package Sparquic.X25519 is
   Key_Size : constant := 32;

   subtype X25519_Key is Byte_Array (1 .. Key_Size);

   Zero_Key   : constant X25519_Key := [others => 0];
   Base_Point : constant X25519_Key := [1 => 9, others => 0];

   --  RFC 7748 Section 5: X25519 scalar multiplication (clamps Scalar per spec).
   function Scalar_Mult
     (Scalar : X25519_Key;
      Point  : X25519_Key) return X25519_Key;

   --  Compute X25519 public key from a 32-byte private key.
   function Public_Key (Secret : X25519_Key) return X25519_Key is
     (Scalar_Mult (Secret, Base_Point));

   --  Constant-time check for all-zero shared secret (RFC 7748 Section 6.1).
   function Is_All_Zero (K : X25519_Key) return Boolean;

end Sparquic.X25519;
