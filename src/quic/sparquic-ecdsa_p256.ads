pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  100% Pure SPARK Constant-Time ECDSA over NIST P-256 (secp256r1 / prime256v1):
--    * FIPS 186-4 / SEC 2 P-256 field & scalar Montgomery arithmetic (zero division)
--    * Renes-Costello-Batina (2015) complete exception-free projective point addition
--    * Constant-time 256-bit Montgomery-style scalar multiplication (branchless cswap/cmov)
--    * RFC 6979 deterministic nonce generation (HMAC-SHA256)
--    * RFC 8446 TLS 1.3 ecdsa_secp256r1_sha256 (0x0403) ASN.1 DER signature encoding
package Sparquic.ECDSA_P256 is
   Scalar_Size  : constant := 32;
   Coord_Size   : constant := 32;
   Point_Size   : constant := 65;
   Max_DER_Size : constant := 72;

   subtype P256_Scalar       is Byte_Array (1 .. Scalar_Size);
   subtype P256_Coord        is Byte_Array (1 .. Coord_Size);
   subtype P256_Public_Point is Byte_Array (1 .. Point_Size);
   subtype P256_DER_Sig      is Byte_Array (1 .. Max_DER_Size);

   Zero_P256_Scalar : constant P256_Scalar       := [others => 0];
   Zero_P256_Point  : constant P256_Public_Point := [others => 0];
   Zero_P256_DER    : constant P256_DER_Sig      := [others => 0];

   --  Derive uncompressed affine public key coordinates (X, Y) = [Priv_Key] * G.
   procedure Derive_Public_Key
     (Priv_Key : P256_Scalar;
      Pub_X    : out P256_Coord;
      Pub_Y    : out P256_Coord);

   --  RFC 8446 Section 4.2.8.2: Derive 65-byte uncompressed TLS key_share (0x04 || X || Y).
   procedure Derive_Public_Point
     (Priv_Key  : P256_Scalar;
      Pub_Point : out P256_Public_Point)
   with
     Post => Pub_Point (1) = 16#04#;

   --  Validate 65-byte uncompressed secp256r1 point: prefix 0x04, X < p, Y < p,
   --  and NIST P-256 curve equation Y^2 == X^3 - 3X + b (mod p).
   function Is_Valid_Public_Point (Pub : P256_Public_Point) return Boolean;

   --  RFC 8446 / SP 800-56A constant-time ECDHE shared secret over secp256r1.
   procedure ECDH_Shared_Secret
     (Priv_Key : P256_Scalar;
      Peer_Pub : P256_Public_Point;
      Shared   : out P256_Coord;
      Status   : out Status_Code);

   --  RFC 6979 deterministic ECDSA-P256-SHA256 raw (R, S) signature.
   procedure Sign_Deterministic
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      R_Out    : out P256_Scalar;
      S_Out    : out P256_Scalar)
   with
     Pre => Msg'Length <= 8192;

   --  TLS 1.3 (0x0403) ASN.1 DER-encoded ECDSA-P256-SHA256 signature.
   procedure Sign_DER
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      Sig_Buf  : out P256_DER_Sig;
      Sig_Len  : out Natural)
   with
     Pre  => Msg'Length <= 8192,
     Post => Sig_Len >= 8 and then Sig_Len <= Max_DER_Size;

   --  Verify an ASN.1 DER-encoded ECDSA-P256-SHA256 signature against (Pub_X, Pub_Y).
   function Verify_DER
     (Pub_X   : P256_Coord;
      Pub_Y   : P256_Coord;
      Msg     : Byte_Array;
      Sig_DER : Byte_Array) return Boolean
   with
     Pre => Msg'Length <= 8192
       and then Sig_DER'First = 1
       and then Sig_DER'Length <= Max_DER_Size;

end Sparquic.ECDSA_P256;
