pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts: RFC 8032 Ed25519 digital signatures
--  (TLS 1.3 signature scheme ed25519 = 0x0807 for CertificateVerify).
--  Note: Curve/SHA-512 signing delegates to trusted HW_Crypto; peer Ed25519
--  verification in TLS 1.3 delegates to HW_Crypto.Verify_Client_Cert_And_Sig /
--  Verify_Server_Cert_And_Sig. Contracts below tie Derive_Public_Key and
--  deterministic Sign to slice-invariant models (Seed, Normalize_Slice(Message)).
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

   --  Derive the 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 §5.1.5).
   function Derive_Public_Key (Seed : Ed25519_Seed) return Ed25519_Public with
     Global => null,
     Post   => Derive_Public_Key'Result = Spec_Ed25519_Pub (Seed);

   --  Compute a deterministic 64-byte RFC 8032 §5.1.6 Ed25519 signature over Message.
   function Sign
     (Seed    : Ed25519_Seed;
      Message : Byte_Array) return Ed25519_Signature
   with
     Global => null,
     Pre    => Message'Length <= 4096,
     Post   => Sign'Result = Spec_Ed25519_Sign (Seed, Normalize_Slice (Message));

end Sparquic.Ed25519;
