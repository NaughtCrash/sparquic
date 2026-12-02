with Ada.Text_IO;
with Sparquic.Types;          use Sparquic.Types;
with Sparquic.Header;         use Sparquic.Header;
with Sparquic.Frame;          use Sparquic.Frame;
with Sparquic.Packet_Number;  use Sparquic.Packet_Number;
with Sparquic.SHA256;            use Sparquic.SHA256;
with Sparquic.SHA512;
with Sparquic.AES_GCM;           use Sparquic.AES_GCM;
with Sparquic.ChaCha20_Poly1305; use Sparquic.ChaCha20_Poly1305;
with Sparquic.ECDSA_P256;        use Sparquic.ECDSA_P256;
with Sparquic.Crypto;            use Sparquic.Crypto;
with Sparquic.Initial_Packet;    use Sparquic.Initial_Packet;
with Sparquic.Protected_Packet;  use Sparquic.Protected_Packet;
with Test_Runner;             use Test_Runner;

package body Test_QUIC_Crypto is

   procedure Run_PN_Tests is
      Buf    : Datagram_Buffer := [others => 0];
      Trunc  : U32;
      Full   : Packet_Number_Value;
      Status : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Packet_Number (RFC 9000 A.2/A.3) ===");

      --  1. RFC 9000 Appendix A.2: Encoded_PN_Length examples
      Check ("RFC 9000 A.2: PN=0xAC5C02, Largest_Acked=0xABE8BC => 2 bytes",
             Encoded_PN_Length (16#AC5C02#, 16#ABE8BC#, True) = 2);
      Check ("RFC 9000 A.2: PN=0xACE8FE, Largest_Acked=0xABE8BC => 3 bytes",
             Encoded_PN_Length (16#ACE8FE#, 16#ABE8BC#, True) = 3);

      --  2. RFC 9000 Appendix A.3: official reconstruction example
      --     largest_pn = 0xa82f30ea, truncated = 0x9b32 (2 bytes) => 0xa82f9b32
      Full := Reconstruct_PN (16#A82F_30EA#, True, 16#9B32#, 2);
      Check ("RFC 9000 A.3: Reconstruct(0xA82F30EA, 0x9B32, 2B) == 0xA82F9B32",
             Full = 16#A82F_9B32#);

      --  3. Wrap-around reconstruction across 1-byte boundary (255 -> 256)
      Full := Reconstruct_PN (255, True, 0, 1);
      Check ("1-byte wrap-around Reconstruct(255, 0x00, 1B) == 256", Full = 256);

      --  4. Encode + Decode + Reconstruct round-trip
      Encode_PN (16#1234_5678#, 4, Buf, 1, Status);
      Decode_PN_Truncated (Buf, 1, 4, 4, Trunc, Status);
      Full := Reconstruct_PN (16#1234_5600#, True, Trunc, 4);
      Check ("4-byte PN Encode/Decode/Reconstruct round-trip",
             Status = Ok and then Trunc = 16#1234_5678# and then Full = 16#1234_5678#);
   end Run_PN_Tests;

   procedure Run_SHA256_AES_Tests is
      Empty_Bytes : constant Byte_Array (1 .. 0) := [others => 0];
      ABC_Bytes   : constant Byte_Array (1 .. 3) := [16#61#, 16#62#, 16#63#];
      D           : SHA256_Digest;

      --  FIPS 180-4 SHA-256("abc")
      Exp_ABC : constant SHA256_Digest :=
        [16#BA#, 16#78#, 16#16#, 16#BF#, 16#8F#, 16#01#, 16#CF#, 16#EA#,
         16#41#, 16#41#, 16#40#, 16#DE#, 16#5D#, 16#AE#, 16#22#, 16#23#,
         16#B0#, 16#03#, 16#61#, 16#A3#, 16#96#, 16#17#, 16#7A#, 16#9C#,
         16#B4#, 16#10#, 16#FF#, 16#61#, 16#F2#, 16#00#, 16#15#, 16#AD#];

      --  FIPS 180-4 SHA-256("")
      Exp_Empty : constant SHA256_Digest :=
        [16#E3#, 16#B0#, 16#C4#, 16#42#, 16#98#, 16#FC#, 16#1C#, 16#14#,
         16#9A#, 16#FB#, 16#F4#, 16#C8#, 16#99#, 16#6F#, 16#B9#, 16#24#,
         16#27#, 16#AE#, 16#41#, 16#E4#, 16#64#, 16#9B#, 16#93#, 16#4C#,
         16#A4#, 16#95#, 16#99#, 16#1B#, 16#78#, 16#52#, 16#B8#, 16#55#];

      --  FIPS 197 Appendix C.1 AES-128 vector
      AES_Key : constant AES128_Key :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
         16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#];
      AES_PT  : constant AES128_Block :=
        [16#00#, 16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#,
         16#88#, 16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#, 16#FF#];
      AES_Exp : constant AES128_Block :=
        [16#69#, 16#C4#, 16#E0#, 16#D8#, 16#6A#, 16#7B#, 16#04#, 16#30#,
         16#D8#, 16#CD#, 16#B7#, 16#80#, 16#70#, 16#B4#, 16#C5#, 16#5A#];

      --  NIST SP 800-38D AES-128-GCM Test Case 1 (all-zero key, nonce, empty PT/AAD)
      GCM_Exp_Tag_1 : constant GCM_Tag :=
        [16#58#, 16#E2#, 16#FC#, 16#CE#, 16#FA#, 16#7E#, 16#30#, 16#61#,
         16#36#, 16#7F#, 16#1D#, 16#57#, 16#A4#, 16#E7#, 16#45#, 16#5A#];

      --  NIST SP 800-38D AES-128-GCM Test Case 2 (all-zero key, nonce, 16B zero PT)
      GCM_Exp_CT_2 : constant AES128_Block :=
        [16#03#, 16#88#, 16#DA#, 16#CE#, 16#60#, 16#B6#, 16#A3#, 16#92#,
         16#F3#, 16#28#, 16#C2#, 16#B9#, 16#71#, 16#B2#, 16#FE#, 16#78#];
      GCM_Exp_Tag_2 : constant GCM_Tag :=
        [16#AB#, 16#6E#, 16#47#, 16#D4#, 16#2C#, 16#EC#, 16#13#, 16#BD#,
         16#F5#, 16#3A#, 16#67#, 16#B2#, 16#12#, 16#57#, 16#BD#, 16#DF#];

      CT0    : Byte_Array (1 .. 0);
      CT16   : AES128_Block;
      PT16   : AES128_Block;
      Tag    : GCM_Tag;
      Status : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Pure SPARK SHA-256 & AES-128-GCM ===");

      D := Hash (Empty_Bytes);
      Check ("FIPS 180-4 SHA-256("""") exact digest match", D = Exp_Empty);

      D := Hash (ABC_Bytes);
      Check ("FIPS 180-4 SHA-256(""abc"") exact digest match", D = Exp_ABC);

      Check ("FIPS 197 Appendix C.1 AES-128 Encrypt_Block exact match",
             Encrypt_Block (AES_Key, AES_PT) = AES_Exp);

      Sparquic.AES_GCM.Seal (Zero_Key, Zero_Nonce, Empty_Bytes, Empty_Bytes, CT0, Tag);
      Check ("NIST SP 800-38D AES-128-GCM TC1 (empty) tag match", Tag = GCM_Exp_Tag_1);

      Sparquic.AES_GCM.Seal (Zero_Key, Zero_Nonce, Empty_Bytes, Zero_Block, CT16, Tag);
      Check ("NIST SP 800-38D AES-128-GCM TC2 (16B zero) CT & tag match",
             CT16 = GCM_Exp_CT_2 and then Tag = GCM_Exp_Tag_2);

      Sparquic.AES_GCM.Open (Zero_Key, Zero_Nonce, Empty_Bytes, CT16, Tag, PT16, Status);
      Check ("AES-128-GCM Open recovers exact plaintext",
             Status = Ok and then PT16 = Zero_Block);

      --  Tampered tag must fail and zero plaintext
      Tag (16) := Tag (16) xor 16#01#;
      Sparquic.AES_GCM.Open (Zero_Key, Zero_Nonce, Empty_Bytes, CT16, Tag, PT16, Status);
      Check ("AES-128-GCM rejects tampered tag with Auth_Failed and zeroed PT",
             Status = Auth_Failed and then PT16 = Zero_Block);
   end Run_SHA256_AES_Tests;

   procedure Run_RFC9001_Initial_Tests is
      --  RFC 9001 Appendix A.1 Official QUIC v1 Client DCID: 0x8394c8f03e515708
      DCID : constant Connection_ID :=
        (Length => 8,
         Data   => [16#83#, 16#94#, 16#C8#, 16#F0#,
                    16#3E#, 16#51#, 16#57#, 16#08#, others => 0]);
      SCID : constant Connection_ID := Empty_CID;

      --  RFC 9001 Appendix A.1 Expected Client Initial Keys
      Exp_Cli_Secret : constant SHA256_Digest :=
        [16#C0#, 16#0C#, 16#F1#, 16#51#, 16#CA#, 16#5B#, 16#E0#, 16#75#,
         16#ED#, 16#0E#, 16#BF#, 16#B5#, 16#C8#, 16#03#, 16#23#, 16#C4#,
         16#2D#, 16#6B#, 16#7D#, 16#B6#, 16#78#, 16#81#, 16#28#, 16#9A#,
         16#F4#, 16#00#, 16#8F#, 16#1F#, 16#6C#, 16#35#, 16#7A#, 16#EA#];
      Exp_Cli_Key : constant AES128_Key :=
        [16#1F#, 16#36#, 16#96#, 16#13#, 16#DD#, 16#76#, 16#D5#, 16#46#,
         16#77#, 16#30#, 16#EF#, 16#CB#, 16#E3#, 16#B1#, 16#A2#, 16#2D#];
      Exp_Cli_IV : constant GCM_Nonce :=
        [16#FA#, 16#04#, 16#4B#, 16#2F#, 16#42#, 16#A3#,
         16#FD#, 16#3B#, 16#46#, 16#FB#, 16#25#, 16#5C#];
      Exp_Cli_HP : constant AES128_Key :=
        [16#9F#, 16#50#, 16#44#, 16#9E#, 16#04#, 16#A0#, 16#E8#, 16#10#,
         16#28#, 16#3A#, 16#1E#, 16#99#, 16#33#, 16#AD#, 16#ED#, 16#D2#];

      --  RFC 9001 Appendix A.1 Expected Server Initial Keys
      Exp_Srv_Secret : constant SHA256_Digest :=
        [16#3C#, 16#19#, 16#98#, 16#28#, 16#FD#, 16#13#, 16#9E#, 16#FD#,
         16#21#, 16#6C#, 16#15#, 16#5A#, 16#D8#, 16#44#, 16#CC#, 16#81#,
         16#FB#, 16#82#, 16#FA#, 16#8D#, 16#74#, 16#46#, 16#FA#, 16#7D#,
         16#78#, 16#BE#, 16#80#, 16#3A#, 16#CD#, 16#DA#, 16#95#, 16#1B#];
      Exp_Srv_Key : constant AES128_Key :=
        [16#CF#, 16#3A#, 16#53#, 16#31#, 16#65#, 16#3C#, 16#36#, 16#4C#,
         16#88#, 16#F0#, 16#F3#, 16#79#, 16#B6#, 16#06#, 16#7E#, 16#37#];
      Exp_Srv_IV : constant GCM_Nonce :=
        [16#0A#, 16#C1#, 16#49#, 16#3C#, 16#A1#, 16#90#,
         16#58#, 16#53#, 16#B0#, 16#BB#, 16#A0#, 16#3E#];
      Exp_Srv_HP : constant AES128_Key :=
        [16#C2#, 16#06#, 16#B8#, 16#D9#, 16#B9#, 16#F0#, 16#F3#, 16#76#,
         16#44#, 16#43#, 16#0B#, 16#49#, 16#0E#, 16#EA#, 16#A3#, 16#14#];

      Cli_Keys : QUIC_Keys;
      Srv_Keys : QUIC_Keys;

      Frame_Buf   : Datagram_Buffer := [others => 0];
      Hello_Bytes : constant Byte_Array (1 .. 5) := [16#48#, 16#65#, 16#6C#, 16#6C#, 16#6F#];
      F_Len       : Natural;
      P_Len       : Natural;
      Wire        : Datagram;
      Parsed      : Parsed_Initial;
      F1, F2      : Frame_Info;
      C1, C2      : Natural;
      Status      : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Crypto & Initial_Packet (RFC 9001 A.1) ===");

      Derive_Initial_Keys (DCID, Cli_Keys, Srv_Keys);

      Check ("RFC 9001 A.1: client_initial_secret exact match",
             Cli_Keys.Secret = Exp_Cli_Secret);
      Check ("RFC 9001 A.1: client key/iv/hp exact match",
             Cli_Keys.Key = Exp_Cli_Key
             and then Cli_Keys.IV = Exp_Cli_IV
             and then Cli_Keys.HP = Exp_Cli_HP);
      Check ("RFC 9001 A.1: server_initial_secret exact match",
             Srv_Keys.Secret = Exp_Srv_Secret);
      Check ("RFC 9001 A.1: server key/iv/hp exact match",
             Srv_Keys.Key = Exp_Srv_Key
             and then Srv_Keys.IV = Exp_Srv_IV
             and then Srv_Keys.HP = Exp_Srv_HP);

      --  Build full 1200-byte protected QUIC v1 Initial packet containing CRYPTO + PING
      Encode_Crypto (0, Hello_Bytes, Frame_Buf, 1, F_Len, Status);
      Encode_Ping (Frame_Buf, 1 + F_Len, P_Len, Status);

      Build_Protected_Initial
        (DCID         => DCID,
         SCID         => SCID,
         Token        => Empty_Token,
         PN           => 2,
         PN_Len       => 4,
         Plain_Frames => Frame_Buf (1 .. F_Len + P_Len),
         Keys         => Cli_Keys,
         Pad_To_1200  => True,
         Out_Packet   => Wire,
         Status       => Status);

      Check ("Build_Protected_Initial produces RFC 9000 >= 1200-byte protected packet",
             Status = Ok and then Wire.Length >= Min_QUIC_Initial_Size);

      Parse_Protected_Initial
        (Wire        => Wire,
         Keys        => Cli_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => Status);

      Check ("Parse_Protected_Initial decrypts, authenticates, and recovers PN=2",
             Status = Ok
             and then Parsed.Header.Packet_Type = Initial
             and then Parsed.Header.Version = QUIC_Version_1
             and then CIDs_Equal (Parsed.Header.DCID, DCID)
             and then Parsed.Packet_Number = 2
             and then Parsed.PN_Len = 4);

      Decode_Frame (Parsed.Payload.Data, 1, Parsed.Payload.Length, F1, C1, Status);
      Decode_Frame (Parsed.Payload.Data, 1 + C1, Parsed.Payload.Length, F2, C2, Status);
      Check ("Decrypted Initial payload yields exact CRYPTO('Hello') + PING frames",
             Status = Ok
             and then F1.Kind = Crypto_Frame
             and then F1.Data_Length = 5
             and then Parsed.Payload.Data (F1.Data_Offset) = 16#48#
             and then F2.Kind = Ping_Frame);

      --  Wrong key (server keys on client packet) must fail authentication
      Parse_Protected_Initial (Wire, Srv_Keys, 0, False, Parsed, Status);
      Check ("Decrypting with wrong keys fails cleanly (Invalid_Header or Auth_Failed)",
             (Status = Auth_Failed or else Status = Invalid_Header)
             and then Parsed.Payload.Length = 0);

      --  Tampering with protected ciphertext byte must fail authentication
      Wire.Data (Wire.Length) := Wire.Data (Wire.Length) xor 16#FF#;
      Parse_Protected_Initial (Wire, Cli_Keys, 0, False, Parsed, Status);
      Check ("Tampered Initial packet rejected with Auth_Failed",
             Status = Auth_Failed and then Parsed.Payload.Length = 0);
   end Run_RFC9001_Initial_Tests;

   procedure Run_ChaCha20_P256_Tests is
      --  RFC 8439 Section 2.5.2 Official Poly1305 One-Time Key & Message
      Poly_OTK : constant ChaCha20_Key :=
        [16#85#, 16#D6#, 16#BE#, 16#78#, 16#57#, 16#55#, 16#6D#, 16#33#,
         16#7F#, 16#44#, 16#52#, 16#FE#, 16#42#, 16#D5#, 16#06#, 16#A8#,
         16#01#, 16#03#, 16#80#, 16#8A#, 16#FB#, 16#0D#, 16#B2#, 16#FD#,
         16#4A#, 16#BF#, 16#F6#, 16#AF#, 16#41#, 16#49#, 16#F5#, 16#1B#];
      CFRG_Str : constant String := "Cryptographic Forum Research Group";
      CFRG_Msg : Byte_Array (1 .. CFRG_Str'Length);
      Exp_Poly : constant Poly1305_Tag :=
        [16#A8#, 16#06#, 16#1D#, 16#C1#, 16#30#, 16#51#, 16#36#, 16#C6#,
         16#C2#, 16#2B#, 16#8B#, 16#AF#, 16#0C#, 16#01#, 16#27#, 16#A9#];

      CC_AAD   : constant Byte_Array (1 .. 4)  := [16#50#, 16#51#, 16#52#, 16#53#];
      CC_PT    : constant Byte_Array (1 .. 16) := [1 .. 16 => 16#42#];
      CC_CT    : Byte_Array (1 .. 16);
      CC_Dec   : Byte_Array (1 .. 16);
      CC_Tag   : Poly1305_Tag;
      CC_Nonce : constant ChaCha20_Nonce := [12 => 16#07#, others => 0];
      CC_St    : Status_Code;

      --  ChaCha20 QUIC Short Header Packet Protection round-trip
      Sec      : constant SHA256_Digest := [others => 16#33#];
      CC_Keys  : QUIC_Keys;
      DCID     : constant Connection_ID := (Length => 8, Data => [1 .. 8 => 16#AA#, others => 0]);
      Ping_Frm : constant Byte_Array (1 .. 1) := [1 => 16#01#];
      Short_W  : Datagram;
      Short_P  : Parsed_Short;

      --  RFC 6979 Section A.2.5 Official NIST P-256 Test Vector ("sample")
      P256_Priv : constant P256_Scalar :=
        [16#C9#, 16#AF#, 16#A9#, 16#D8#, 16#45#, 16#BA#, 16#75#, 16#16#,
         16#6B#, 16#5C#, 16#21#, 16#57#, 16#67#, 16#B1#, 16#D6#, 16#93#,
         16#4E#, 16#50#, 16#C3#, 16#DB#, 16#36#, 16#E8#, 16#9B#, 16#12#,
         16#7B#, 16#8A#, 16#62#, 16#2B#, 16#12#, 16#0F#, 16#67#, 16#21#];
      Exp_UX : constant P256_Coord :=
        [16#60#, 16#FE#, 16#D4#, 16#BA#, 16#25#, 16#5A#, 16#9D#, 16#31#,
         16#C9#, 16#61#, 16#EB#, 16#74#, 16#C6#, 16#35#, 16#6D#, 16#68#,
         16#C0#, 16#49#, 16#B8#, 16#92#, 16#3B#, 16#61#, 16#FA#, 16#6C#,
         16#E6#, 16#69#, 16#62#, 16#2E#, 16#60#, 16#F2#, 16#9F#, 16#B6#];
      Exp_UY : constant P256_Coord :=
        [16#79#, 16#03#, 16#FE#, 16#10#, 16#08#, 16#B8#, 16#BC#, 16#99#,
         16#A4#, 16#1A#, 16#E9#, 16#E9#, 16#56#, 16#28#, 16#BC#, 16#64#,
         16#F2#, 16#F1#, 16#B2#, 16#0C#, 16#2D#, 16#7E#, 16#9F#, 16#51#,
         16#77#, 16#A3#, 16#C2#, 16#94#, 16#D4#, 16#46#, 16#22#, 16#99#];
      Exp_R : constant P256_Scalar :=
        [16#EF#, 16#D4#, 16#8B#, 16#2A#, 16#AC#, 16#B6#, 16#A8#, 16#FD#,
         16#11#, 16#40#, 16#DD#, 16#9C#, 16#D4#, 16#5E#, 16#81#, 16#D6#,
         16#9D#, 16#2C#, 16#87#, 16#7B#, 16#56#, 16#AA#, 16#F9#, 16#91#,
         16#C3#, 16#4D#, 16#0E#, 16#A8#, 16#4E#, 16#AF#, 16#37#, 16#16#];
      Exp_S : constant P256_Scalar :=
        [16#F7#, 16#CB#, 16#1C#, 16#94#, 16#2D#, 16#65#, 16#7C#, 16#41#,
         16#D4#, 16#36#, 16#C7#, 16#A1#, 16#B6#, 16#E2#, 16#9F#, 16#65#,
         16#F3#, 16#E9#, 16#00#, 16#DB#, 16#B9#, 16#AF#, 16#F4#, 16#06#,
         16#4D#, 16#C4#, 16#AB#, 16#2F#, 16#84#, 16#3A#, 16#CD#, 16#A8#];
      Sample_M : constant Byte_Array (1 .. 6) :=
        [16#73#, 16#61#, 16#6D#, 16#70#, 16#6C#, 16#65#]; -- "sample"
      Bad_M    : constant Byte_Array (1 .. 6) :=
        [16#73#, 16#61#, 16#6D#, 16#70#, 16#6C#, 16#66#];
      UX, UY   : P256_Coord;
      Got_R    : P256_Scalar;
      Got_S    : P256_Scalar;
      DER_Sig  : P256_DER_Sig;
      DER_Len  : Natural;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Pure SPARK ChaCha20-Poly1305 & ECDSA P-256 ===");

      for I in CFRG_Str'Range loop
         CFRG_Msg (I - CFRG_Str'First + 1) := Byte (Character'Pos (CFRG_Str (I)));
      end loop;
      Check ("RFC 8439 2.5.2 Poly1305 MAC exact vector match",
             Poly1305_MAC (Poly_OTK, CFRG_Msg) = Exp_Poly);

      Sparquic.ChaCha20_Poly1305.Seal (Poly_OTK, CC_Nonce, CC_AAD, CC_PT, CC_CT, CC_Tag);
      Sparquic.ChaCha20_Poly1305.Open (Poly_OTK, CC_Nonce, CC_AAD, CC_CT, CC_Tag, CC_Dec, CC_St);
      Check ("ChaCha20-Poly1305 AEAD Seal/Open round-trip exact match",
             CC_St = Ok and then CC_Dec = CC_PT);

      CC_Tag (1) := CC_Tag (1) xor 16#80#;
      Sparquic.ChaCha20_Poly1305.Open (Poly_OTK, CC_Nonce, CC_AAD, CC_CT, CC_Tag, CC_Dec, CC_St);
      Check ("ChaCha20-Poly1305 rejects tampered tag & zeroizes plaintext",
             CC_St = Auth_Failed and then CC_Dec = [1 .. 16 => 0]);

      Derive_Packet_Keys_Alg (Sec, AEAD_ChaCha20_Poly1305, CC_Keys);
      Build_Protected_Short (DCID, False, False, 7, 2, Ping_Frm, CC_Keys, Short_W, CC_St);
      Parse_Protected_Short (Short_W, 8, CC_Keys, 6, True, Short_P, CC_St);
      Check ("RFC 9001 5.4.4 ChaCha20 Short Header protection + AEAD round-trip",
             CC_St = Ok and then Short_P.Packet_Number = 7);

      Derive_Public_Key (P256_Priv, UX, UY);
      Check ("RFC 6979 A.2.5 NIST P-256 public key (Ux, Uy) exact match",
             UX = Exp_UX and then UY = Exp_UY);

      Sign_Deterministic (P256_Priv, Sample_M, Got_R, Got_S);
      Check ("RFC 6979 A.2.5 deterministic ECDSA-P256 (r, s) exact match",
             Got_R = Exp_R and then Got_S = Exp_S);

      Sign_DER (P256_Priv, Sample_M, DER_Sig, DER_Len);
      Check ("ECDSA-P256 ASN.1 DER Sign_DER/Verify_DER round-trip & tamper rejection",
             Verify_DER (UX, UY, Sample_M, DER_Sig (1 .. DER_Len))
             and then not Verify_DER (UX, UY, Bad_M, DER_Sig (1 .. DER_Len)));
   end Run_ChaCha20_P256_Tests;

   procedure Run_SHA384_AES256_Tests is
      Empty_Bytes : constant Byte_Array (1 .. 0) := [others => 0];
      ABC_Bytes   : constant Byte_Array (1 .. 3) := [16#61#, 16#62#, 16#63#];
      Exp_384_Empty : constant Sparquic.SHA512.SHA384_Digest :=
        [16#38#, 16#B0#, 16#60#, 16#A7#, 16#51#, 16#AC#, 16#96#, 16#38#,
         16#4C#, 16#D9#, 16#32#, 16#7E#, 16#B1#, 16#B1#, 16#E3#, 16#6A#,
         16#21#, 16#FD#, 16#B7#, 16#11#, 16#14#, 16#BE#, 16#07#, 16#43#,
         16#4C#, 16#0C#, 16#C7#, 16#BF#, 16#63#, 16#F6#, 16#E1#, 16#DA#,
         16#27#, 16#4E#, 16#DE#, 16#BF#, 16#E7#, 16#6F#, 16#65#, 16#FB#,
         16#D5#, 16#1A#, 16#D2#, 16#F1#, 16#48#, 16#98#, 16#B9#, 16#5B#];
      Exp_384_ABC : constant Sparquic.SHA512.SHA384_Digest :=
        [16#CB#, 16#00#, 16#75#, 16#3F#, 16#45#, 16#A3#, 16#5E#, 16#8B#,
         16#B5#, 16#A0#, 16#3D#, 16#69#, 16#9A#, 16#C6#, 16#50#, 16#07#,
         16#27#, 16#2C#, 16#32#, 16#AB#, 16#0E#, 16#DE#, 16#D1#, 16#63#,
         16#1A#, 16#8B#, 16#60#, 16#5A#, 16#43#, 16#FF#, 16#5B#, 16#ED#,
         16#80#, 16#86#, 16#07#, 16#2B#, 16#A1#, 16#E7#, 16#CC#, 16#23#,
         16#58#, 16#BA#, 16#EC#, 16#A1#, 16#34#, 16#C8#, 16#25#, 16#A7#];

      --  FIPS 197 Appendix C.3 AES-256 vector
      Key256 : constant AES256_Key :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
         16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#,
         16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
         16#18#, 16#19#, 16#1A#, 16#1B#, 16#1C#, 16#1D#, 16#1E#, 16#1F#];
      PT16 : constant AES128_Block :=
        [16#00#, 16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#,
         16#88#, 16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#, 16#FF#];
      Exp_AES256 : constant AES128_Block :=
        [16#8E#, 16#A2#, 16#B7#, 16#CA#, 16#51#, 16#67#, 16#45#, 16#BF#,
         16#EA#, 16#FC#, 16#49#, 16#90#, 16#4B#, 16#49#, 16#60#, 16#89#];

      --  NIST SP 800-38D AES-256-GCM TC14 (all-zero key/IV, 16B zero PT)
      Zero_K256 : constant AES256_Key   := [others => 0];
      Zero_IV   : constant GCM_Nonce    := [others => 0];
      Zero_PT16 : constant AES128_Block := [others => 0];
      Exp_GCM256_CT : constant AES128_Block :=
        [16#CE#, 16#A7#, 16#40#, 16#3D#, 16#4D#, 16#60#, 16#6B#, 16#6E#,
         16#07#, 16#4E#, 16#C5#, 16#D3#, 16#BA#, 16#F3#, 16#9D#, 16#18#];
      Exp_GCM256_Tag : constant GCM_Tag :=
        [16#D0#, 16#D1#, 16#C8#, 16#A7#, 16#99#, 16#99#, 16#6B#, 16#F0#,
         16#26#, 16#5B#, 16#98#, 16#B5#, 16#D4#, 16#8A#, 16#B9#, 16#19#];

      CT16      : AES128_Block;
      Dec16     : AES128_Block;
      Tag       : GCM_Tag;
      St        : Status_Code;
      Sec384    : constant Sparquic.SHA512.SHA384_Digest := [others => 16#5A#];
      Keys256   : QUIC_Keys;
      DCID      : constant Connection_ID := (Length => 8, Data => [1 .. 8 => 16#BC#, others => 0]);
      Ping_Frm  : constant Byte_Array (1 .. 1) := [1 => 16#01#];
      Short_W   : Datagram;
      Short_P   : Parsed_Short;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Pure SPARK SHA-384 & AES-256-GCM (0x1302) ===");
      Check ("FIPS 180-4 SHA-384('') exact digest match",
             Sparquic.SHA512.Hash_384 (Empty_Bytes) = Exp_384_Empty);
      Check ("FIPS 180-4 SHA-384('abc') exact digest match",
             Sparquic.SHA512.Hash_384 (ABC_Bytes) = Exp_384_ABC);
      Check ("FIPS 197 C.3 AES-256 Encrypt_Block_256 exact match",
             Encrypt_Block_256 (Key256, PT16) = Exp_AES256);

      Seal_256 (Zero_K256, Zero_IV, Empty_Bytes, Zero_PT16, CT16, Tag);
      Open_256 (Zero_K256, Zero_IV, Empty_Bytes, CT16, Tag, Dec16, St);
      Check ("NIST SP 800-38D AES-256-GCM CT/Tag/Open exact match",
             CT16 = Exp_GCM256_CT and then Tag = Exp_GCM256_Tag
             and then St = Ok and then Dec16 = Zero_PT16);

      Tag (1) := Tag (1) xor 16#01#;
      Open_256 (Zero_K256, Zero_IV, Empty_Bytes, CT16, Tag, Dec16, St);
      Check ("AES-256-GCM rejects tampered tag & zeroizes plaintext",
             St = Auth_Failed and then Dec16 = [1 .. 16 => 0]);

      Derive_Packet_Keys_384 (Sec384, Keys256);
      Build_Protected_Short (DCID, False, False, 11, 2, Ping_Frm, Keys256, Short_W, St);
      Parse_Protected_Short (Short_W, 8, Keys256, 10, True, Short_P, St);
      Check ("RFC 9001 TLS_AES_256_GCM_SHA384 Short Header round-trip",
             St = Ok and then Short_P.Packet_Number = 11);
   end Run_SHA384_AES256_Tests;

   procedure Run_V2_And_ZeroRTT_Crypto_Tests is
      V2_Cli_Keys  : QUIC_Keys;
      V2_Srv_Keys  : QUIC_Keys;
      DCID         : constant Connection_ID :=
        (Length => 8, Data => [16#83#, 16#94#, 16#C8#, 16#F0#, 16#3E#, 16#51#, 16#57#, 16#08#, others => 0]);
      SCID         : constant Connection_ID :=
        (Length => 4, Data => [1 .. 4 => 16#A2#, others => 0]);
      --  RFC 9369 Appendix A.1 Official QUIC v2 Client Initial Key/IV/HP for DCID 8394c8f03e515708
      Exp_V2_Key   : constant AES128_Key :=
        [16#8B#, 16#1A#, 16#0B#, 16#C1#, 16#21#, 16#28#, 16#42#, 16#90#,
         16#A2#, 16#9E#, 16#09#, 16#71#, 16#B5#, 16#CD#, 16#04#, 16#5D#];
      Exp_V2_IV    : constant GCM_Nonce :=
        [16#91#, 16#F7#, 16#3E#, 16#23#, 16#51#, 16#D8#, 16#FA#, 16#91#,
         16#66#, 16#0E#, 16#90#, 16#9F#];
      Exp_V2_HP    : constant AES128_Key :=
        [16#45#, 16#B9#, 16#5E#, 16#15#, 16#23#, 16#5D#, 16#6F#, 16#45#,
         16#A6#, 16#B1#, 16#9C#, 16#BC#, 16#B0#, 16#29#, 16#4B#, 16#A9#];
      Plain        : constant Byte_Array (1 .. 1) := [1 => 16#01#];
      V2_Init_Wire : Datagram;
      V2_Parsed    : Parsed_Initial;
      V2_Retry_W   : Datagram;
      ZRTT_Wire    : Datagram;
      ZRTT_Parsed  : Parsed_Handshake;
      St           : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: RFC 9369 QUIC v2 & 0-RTT Packet Crypto ===");
      Derive_Initial_Keys_Version (QUIC_Version_2, DCID, V2_Cli_Keys, V2_Srv_Keys);
      Check ("RFC 9369 A.1: QUIC v2 client Initial Key/IV/HP match test vectors",
             V2_Cli_Keys.Is_V2
             and then V2_Cli_Keys.Key = Exp_V2_Key
             and then V2_Cli_Keys.IV  = Exp_V2_IV
             and then V2_Cli_Keys.HP  = Exp_V2_HP);

      Build_Protected_Initial
        (DCID, SCID, Empty_Token, 1, 2, Plain, V2_Cli_Keys, True, V2_Init_Wire, St,
         Version => QUIC_Version_2);
      Parse_Protected_Initial (V2_Init_Wire, V2_Cli_Keys, 0, False, V2_Parsed, St);
      Check ("RFC 9369 QUIC v2 protected Initial (type 0b01) round-trip",
             St = Ok and then V2_Parsed.Header.Version = QUIC_Version_2
             and then V2_Parsed.Header.Packet_Type = Initial
             and then V2_Parsed.Packet_Number = 1);

      Build_Retry_Packet
        (DCID, SCID, SCID, (Length => 4, Data => [1 .. 4 => 16#77#, others => 0]),
         V2_Retry_W, St, Version => QUIC_Version_2);
      Check ("RFC 9369 QUIC v2 Retry packet uses flipped type (0b00) and v2 version",
             St = Ok and then (V2_Retry_W.Data (1) and 16#30#) = 16#00#
             and then V2_Retry_W.Data (2) = 16#6B# and then V2_Retry_W.Length = 35);

      Build_Protected_Zero_RTT
        (DCID, SCID, 5, 2, Plain, V2_Srv_Keys, ZRTT_Wire, St, Version => QUIC_Version_2);
      Parse_Protected_Zero_RTT (ZRTT_Wire, V2_Srv_Keys, 0, False, ZRTT_Parsed, St);
      Check ("Build_Protected_Zero_RTT / Parse_Protected_Zero_RTT v2 round-trip",
             St = Ok and then ZRTT_Parsed.Header.Packet_Type = Zero_RTT
             and then ZRTT_Parsed.Header.Version = QUIC_Version_2
             and then ZRTT_Parsed.Packet_Number = 5);
   end Run_V2_And_ZeroRTT_Crypto_Tests;

   procedure Run is
   begin
      Run_PN_Tests;
      Run_SHA256_AES_Tests;
      Run_RFC9001_Initial_Tests;
      Run_ChaCha20_P256_Tests;
      Run_SHA384_AES256_Tests;
      Run_V2_And_ZeroRTT_Crypto_Tests;
   end Run;

end Test_QUIC_Crypto;
