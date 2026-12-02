pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC module: Pure SPARK RFC 8032 Ed25519 digital signatures
--  (used for TLS 1.3 CertificateVerify in QUIC v1 handshakes).
package Sparquic.Ed25519 is
   Seed_Size      : constant := 32;
   Public_Size    : constant := 32;
   Signature_Size : constant := 64;

   subtype Ed25519_Seed      is Byte_Array (1 .. Seed_Size);
   subtype Ed25519_Public    is Byte_Array (1 .. Public_Size);
   subtype Ed25519_Signature is Byte_Array (1 .. Signature_Size);

   Zero_Seed      : constant Ed25519_Seed      := [others => 0];
   Zero_Public    : constant Ed25519_Public    := [others => 0];
   Zero_Signature : constant Ed25519_Signature := [others => 0];

   --  Derive the 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 Section 5.1.5).
   function Derive_Public_Key (Seed : Ed25519_Seed) return Ed25519_Public;

   --  Compute a deterministic 64-byte RFC 8032 Ed25519 signature over Message.
   function Sign
     (Seed    : Ed25519_Seed;
      Message : Byte_Array) return Ed25519_Signature
   with
     Pre => Message'Length <= 4096;

end Sparquic.Ed25519;
