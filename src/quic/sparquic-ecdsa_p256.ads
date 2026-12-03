pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  NIST P-256 (secp256r1 / prime256v1) ECDHE & ECDSA Cryptography:
--    * Pure-SPARK FIPS 186-4 / SEC 2 P-256 field & scalar Montgomery arithmetic,
--      Renes-Costello-Batina (2015) complete projective addition, 256-bit scalar
--      multiplication, SEC1 uncompressed point validation, ECDH shared-secret
--      derivation, and RFC 6979 deterministic (R, S) signing.
--    * Sign_DER & Verify_DER delegate DER ECDSA signing/verification to
--      Sparquic.HW_Crypto, gated here with strict ITU-T X.690 / RFC 3279 §2.2.3
--      ASN.1 DER Ecdsa-Sig-Value syntax checks (rejecting negative, non-minimal,
--      or trailing-byte DER encodings).
--    * Note: Postconditions prove functional state/format properties and failure
--      zeroization only, not microarchitectural constant-time execution.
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

   --  Big-endian NIST P-256 field prime p and group order n (FIPS 186-4).
   P256_Prime_BE : constant P256_Coord :=
     [16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#00#, 16#00#, 16#00#, 16#01#,
      16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#];

   P256_Order_BE : constant P256_Scalar :=
     [16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#BC#, 16#E6#, 16#FA#, 16#AD#, 16#A7#, 16#17#, 16#9E#, 16#84#,
      16#F3#, 16#B9#, 16#CA#, 16#C2#, 16#FC#, 16#63#, 16#25#, 16#51#];

   function Is_All_Zero_32 (B : P256_Scalar) return Boolean is
     (for all I in B'Range => B (I) = 0)
   with
     Global => null;

   --  Strict ITU-T X.690 ASN.1 DER INTEGER check at Sig(Pos .. Pos + 1 + L - 1)
   --  for positive 256-bit ECDSA scalars (1..33 content bytes, non-negative MSB,
   --  no redundant leading 0x00 byte).
   function Is_Strict_DER_Scalar
     (Sig : Byte_Array;
      Pos : Positive) return Boolean
   is
     (Pos + 2 <= Sig'Last
      and then Sig (Pos) = 16#02#
      and then Natural (Sig (Pos + 1)) in 1 .. 33
      and then Pos + 1 + Natural (Sig (Pos + 1)) <= Sig'Last
      and then (Sig (Pos + 2) and 16#80#) = 0
      and then (if Sig (Pos + 1) = 1 then Sig (Pos + 2) /= 0
                else not (Sig (Pos + 2) = 0
                          and then (Sig (Pos + 3) and 16#80#) = 0)))
   with
     Global => null,
     Pre    => Sig'First = 1
       and then Sig'Length <= Max_DER_Size
       and then Pos <= Max_DER_Size;

   --  Strict RFC 3279 §2.2.3 ASN.1 DER Ecdsa-Sig-Value syntax:
   --  SEQUENCE (0x30) || exact total_len || INTEGER r || INTEGER s, zero trailing bytes.
   function Is_Strict_DER_ECDSA_Sig (Sig : Byte_Array) return Boolean is
     (Sig'Length in 8 .. Max_DER_Size
      and then Sig (1) = 16#30#
      and then Natural (Sig (2)) = Sig'Length - 2
      and then Is_Strict_DER_Scalar (Sig, 3)
      and then (declare
                  R_End : constant Positive := 4 + Natural (Sig (4));
                begin
                  R_End < Sig'Last
                  and then Is_Strict_DER_Scalar (Sig, R_End + 1)
                  and then R_End + 2 + Natural (Sig (R_End + 2)) = Sig'Last))
   with
     Global => null,
     Pre    => Sig'First = 1 and then Sig'Length <= Max_DER_Size;

   --  Derive uncompressed affine public key coordinates (X, Y) = [Priv_Key] * G.
   procedure Derive_Public_Key
     (Priv_Key : P256_Scalar;
      Pub_X    : out P256_Coord;
      Pub_Y    : out P256_Coord)
   with
     Global  => null,
     Depends => ((Pub_X, Pub_Y) => Priv_Key);

   --  RFC 8446 Section 4.2.8.2: Derive 65-byte uncompressed TLS key_share (0x04 || X || Y).
   procedure Derive_Public_Point
     (Priv_Key  : P256_Scalar;
      Pub_Point : out P256_Public_Point)
   with
     Global  => null,
     Depends => (Pub_Point => Priv_Key),
     Post    => Pub_Point (1) = 16#04#;

   --  Validate 65-byte uncompressed secp256r1 point: prefix 0x04, X < p, Y < p,
   --  non-origin, and NIST P-256 curve equation Y^2 == X^3 - 3X + b (mod p).
   function Is_Valid_Public_Point (Pub : P256_Public_Point) return Boolean with
     Global => null,
     Post   => (if Is_Valid_Public_Point'Result then
                  Pub (1) = 16#04#
                  and then not (Is_All_Zero_32 (Pub (2 .. 33))
                                and then Is_All_Zero_32 (Pub (34 .. 65))));

   --  RFC 8446 / SP 800-56A ECDHE shared secret over secp256r1.
   --  Rejects invalid/off-curve Peer_Pub, zero reduced scalar, and infinity/zero X.
   procedure ECDH_Shared_Secret
     (Priv_Key : P256_Scalar;
      Peer_Pub : P256_Public_Point;
      Shared   : out P256_Coord;
      Status   : out Status_Code)
   with
     Global  => null,
     Depends => ((Shared, Status) => (Priv_Key, Peer_Pub)),
     Post    => (Status = Ok or else Status = Auth_Failed)
       and then (if not Is_Valid_Public_Point (Peer_Pub) then Status = Auth_Failed)
       and then (if Status = Ok then
                   Is_Valid_Public_Point (Peer_Pub)
                   and then not Is_All_Zero_32 (Shared)
                 else
                   Shared = Zero_P256_Scalar);

   --  RFC 6979 deterministic ECDSA-P256-SHA256 raw (R, S) signature.
   procedure Sign_Deterministic
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      R_Out    : out P256_Scalar;
      S_Out    : out P256_Scalar)
   with
     Global  => null,
     Depends => ((R_Out, S_Out) => (Priv_Key, Msg)),
     Pre     => Msg'Length <= 8192;

   --  TLS 1.3 (0x0403) ASN.1 DER-encoded ECDSA-P256-SHA256 signature.
   procedure Sign_DER
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      Sig_Buf  : out P256_DER_Sig;
      Sig_Len  : out Natural)
   with
     Global  => null,
     Depends => ((Sig_Buf, Sig_Len) => (Priv_Key, Msg)),
     Pre     => Msg'Length <= 8192,
     Post    => Sig_Len >= 8 and then Sig_Len <= Max_DER_Size;

   --  Verify a strict ASN.1 DER-encoded ECDSA-P256-SHA256 signature against (Pub_X, Pub_Y).
   function Verify_DER
     (Pub_X   : P256_Coord;
      Pub_Y   : P256_Coord;
      Msg     : Byte_Array;
      Sig_DER : Byte_Array) return Boolean
   with
     Global => null,
     Pre    => Msg'Length <= 8192
       and then Sig_DER'First = 1
       and then Sig_DER'Length <= Max_DER_Size,
     Post   => (if Verify_DER'Result then Is_Strict_DER_ECDSA_Sig (Sig_DER));

end Sparquic.ECDSA_P256;
