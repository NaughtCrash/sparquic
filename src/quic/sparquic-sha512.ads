pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts:
--    * FIPS 180-4 §5.3.5 SHA-512 (64B digest; distinct IV from SHA-384, used by Ed25519)
--    * FIPS 180-4 §5.3.4 SHA-384 (48B digest; distinct IV, used by TLS_AES_256_GCM_SHA384)
--    * RFC 2104 HMAC-SHA384 (backed by SPARK-verified LibSparkCrypto LSC.HMAC_SHA384)
--    * RFC 5869 HKDF-Extract-SHA384 & RFC 8446 §7.1 HKDF-Expand-Label-SHA384
package Sparquic.SHA512 is
   Digest_Size     : constant := 64;
   Digest_384_Size : constant := 48;
   Block_Size      : constant := 128;
   Max_Msg_Len_384 : constant := 8192;

   subtype SHA512_Digest   is Byte_Array (1 .. Digest_Size);
   subtype SHA384_Digest   is Byte_Array (1 .. Digest_384_Size);
   subtype HKDF_384_Out_Len is Positive range 1 .. Digest_384_Size;
   Zero_Digest_512 : constant SHA512_Digest := [others => 0];
   Zero_Digest_384 : constant SHA384_Digest := [others => 0];

   function Hash (Data : Byte_Array) return SHA512_Digest with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => Hash'Result = Spec_SHA512 (Normalize_Slice (Data));

   function Hash_384 (Data : Byte_Array) return SHA384_Digest with
     Global => null,
     Pre    => Data'Length <= Max_Msg_Len_384,
     Post   => Hash_384'Result = Spec_SHA384 (Normalize_Slice (Data));

   function HMAC_384
     (Key  : Byte_Array;
      Data : Byte_Array) return SHA384_Digest
   with
     Global => null,
     Pre    => Key'Length <= Max_Msg_Len_384
       and then Data'Length <= Max_Msg_Len_384 - Block_Size;

   function HKDF_Extract_384
     (Salt : Byte_Array;
      IKM  : Byte_Array) return SHA384_Digest
   with
     Global => null,
     Pre    => Salt'Length <= Max_Msg_Len_384
       and then IKM'Length <= Max_Msg_Len_384 - Block_Size,
     Post   => HKDF_Extract_384'Result =
       (if Salt'Length = 0
        then HMAC_384 (Zero_Digest_384, IKM)
        else HMAC_384 (Salt, IKM));

   TLS13_Prefix_384 : constant String := "tls13 ";

   --  RFC 8446 §7.1 HkdfLabel + single-block counter (0x01) wire serializer
   --  for SHA-384 (Out_Len in 1 .. 48 fits in 1 HMAC-SHA384 block), proved
   --  byte-for-byte against the RFC 8446 §7.1 wire format.
   function Build_TLS13_HKDF_Info_384
     (Out_Len : HKDF_384_Out_Len;
      Label   : String;
      Context : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Label'Length <= 32 and then Context'Length <= Digest_384_Size,
     Post   => Build_TLS13_HKDF_Info_384'Result'First = 1
       and then Build_TLS13_HKDF_Info_384'Result'Length =
                  11 + Label'Length + Context'Length
       and then Build_TLS13_HKDF_Info_384'Result (1) = 0
       and then Build_TLS13_HKDF_Info_384'Result (2) = Byte (Out_Len)
       and then Build_TLS13_HKDF_Info_384'Result (3) = Byte (6 + Label'Length)
       and then (for all I in 0 .. 5 =>
                   Build_TLS13_HKDF_Info_384'Result (4 + I) =
                     Byte (Character'Pos (TLS13_Prefix_384 (1 + I))))
       and then (for all I in 0 .. Label'Length - 1 =>
                   Build_TLS13_HKDF_Info_384'Result (10 + I) =
                     Byte (Character'Pos (Label (Label'First + I))))
       and then Build_TLS13_HKDF_Info_384'Result (10 + Label'Length) =
                  Byte (Context'Length)
       and then (for all I in 0 .. Context'Length - 1 =>
                   Build_TLS13_HKDF_Info_384'Result (11 + Label'Length + I) =
                     Context (Context'First + I))
       and then Build_TLS13_HKDF_Info_384'Result
                  (11 + Label'Length + Context'Length) = 16#01#;

   Empty_HKDF_Context_384 : constant Byte_Array (1 .. 0) := [others => 0];

   procedure HKDF_Expand_Label_384
     (Secret  : SHA384_Digest;
      Label   : String;
      Out_Buf : out Byte_Array)
   with
     Global => null,
     Pre    => Label'Length <= 32
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_384_Size,
     Post   => (for all I in 0 .. Out_Buf'Length - 1 =>
                  Out_Buf (Out_Buf'First + I) =
                    HMAC_384
                      (Secret,
                       Build_TLS13_HKDF_Info_384
                         (Out_Buf'Length, Label, Empty_HKDF_Context_384)) (1 + I));

   procedure HKDF_Expand_Label_Context_384
     (Secret  : SHA384_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   with
     Global => null,
     Pre    => Label'Length <= 32
       and then Context'Length <= Digest_384_Size
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_384_Size,
     Post   => (for all I in 0 .. Out_Buf'Length - 1 =>
                  Out_Buf (Out_Buf'First + I) =
                    HMAC_384
                      (Secret,
                       Build_TLS13_HKDF_Info_384
                         (Out_Buf'Length, Label, Context)) (1 + I));

end Sparquic.SHA512;
