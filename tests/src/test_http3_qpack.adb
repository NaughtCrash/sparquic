with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;     use Ada.Text_IO;
with GNAT.OS_Lib;
with Test_Runner;     use Test_Runner;
with Sparquic.Types;  use Sparquic.Types;
with Sparquic.VarInt; use Sparquic.VarInt;
with Sparquic.Header; use Sparquic.Header;
with Sparquic.Frame;  use Sparquic.Frame;
with Sparquic.QPACK;  use Sparquic.QPACK;
with Sparquic.HTTP3;      use Sparquic.HTTP3;
with Sparquic.Stream;     use Sparquic.Stream;
with Sparquic.ECDSA_P256; use Sparquic.ECDSA_P256;
with Sparquic.X25519;
with Sparquic.TLS13;      use Sparquic.TLS13;
with Sparquic.Crypto;     use Sparquic.Crypto;
with Sparquic.Recovery;   use Sparquic.Recovery;
with Sparquic.Connection; use Sparquic.Connection;
with Sparquic.App_Config; use Sparquic.App_Config;
with Interfaces;
with Interfaces.C;
with Interfaces.C.Strings;
with System;

package body Test_HTTP3_QPACK is

   type Positive_List is array (Positive range <>) of Positive;

   Shared_Pool : Stream_Buf_Pool;

   function Str_Eq (Buf : Byte_Array; Len : Natural; Expected : String) return Boolean is
   begin
      if Len /= Expected'Length then
         return False;
      end if;
      for I in 1 .. Len loop
         if Buf (Buf'First + I - 1) /= Byte (Character'Pos (Expected (Expected'First + I - 1))) then
            return False;
         end if;
      end loop;
      return True;
   end Str_Eq;

   procedure Run is
   begin
      Put_Line ("=== Suite: Sparquic.QPACK / HTTP3 / RFC 9218 Priorities ===");

      --  1. QPACK 99-entry RFC 9204 Appendix A static table verification
      declare
         N  : Header_Name_Buf;
         NL : Header_Name_Len;
         V  : Header_Val_Buf;
         VL : Header_Val_Len;
      begin
         Lookup_Static (0, N, NL, V, VL);
         Check ("QPACK static[0] == :authority",
                Str_Eq (N, NL, ":authority") and then VL = 0);

         Lookup_Static (17, N, NL, V, VL);
         Check ("QPACK static[17] == :method GET",
                Str_Eq (N, NL, ":method") and then Str_Eq (V, VL, "GET"));

         Lookup_Static (25, N, NL, V, VL);
         Check ("QPACK static[25] == :status 200",
                Str_Eq (N, NL, ":status") and then Str_Eq (V, VL, "200"));

         Lookup_Static (54, N, NL, V, VL);
         Check ("QPACK static[54] == content-type text/plain;charset=utf-8",
                Str_Eq (N, NL, "content-type")
                and then Str_Eq (V, VL, "text/plain;charset=utf-8"));

         Lookup_Static (64, N, NL, V, VL);
         Check ("QPACK static[64] == :status 204",
                Str_Eq (N, NL, ":status") and then Str_Eq (V, VL, "204"));

         Lookup_Static (92, N, NL, V, VL);
         Check ("QPACK static[92] == server",
                Str_Eq (N, NL, "server") and then VL = 0);

         Lookup_Static (98, N, NL, V, VL);
         Check ("QPACK static[98] == x-frame-options sameorigin",
                Str_Eq (N, NL, "x-frame-options") and then Str_Eq (V, VL, "sameorigin"));
      end;

      --  2. Prefix integer encode/decode round-trip (RFC 7541 Section 5.1)
      declare
         Buf  : Byte_Array (1 .. 16) := [others => 0];
         W, C : Natural;
         Val  : U64;
         St   : Status_Code;
      begin
         Encode_Prefixed_Int (1337, 5, 16#20#, Buf, 1, W, St);
         Check ("RFC 7541 prefix-int 1337 (5-bit) matches [3F 9A 0A]",
                St = Ok and then W = 3
                and then Buf (1) = 16#3F# and then Buf (2) = 16#9A# and then Buf (3) = 16#0A#);

         Decode_Prefixed_Int (Buf, 1, 3, 5, Val, C, St);
         Check ("RFC 7541 prefix-int decode recovers 1337",
                St = Ok and then C = 3 and then Val = 1337);
      end;

      --  3. RFC 7541 Appendix B Canonical Huffman Decoder (RFC 7541 C.4.1 / C.4.2 vectors)
      declare
         Huff_Host : constant Byte_Array (1 .. 12) :=
           [16#F1#, 16#E3#, 16#C2#, 16#E5#, 16#F2#, 16#3A#,
            16#6B#, 16#A0#, 16#AB#, 16#90#, 16#F4#, 16#FF#];
         Huff_NC   : constant Byte_Array (1 .. 6) :=
           [16#A8#, 16#EB#, 16#10#, 16#64#, 16#9C#, 16#BF#];
         Bad_Pad   : constant Byte_Array (1 .. 2) := [16#F1#, 16#00#];
         Dst       : Byte_Array (1 .. 64);
         Out_Len   : Natural;
         St        : Status_Code;
      begin
         Decode_Huffman (Huff_Host, Dst, Out_Len, St);
         Check ("RFC 7541 Huffman decodes 'www.example.com'",
                St = Ok and then Str_Eq (Dst, Out_Len, "www.example.com"));

         Decode_Huffman (Huff_NC, Dst, Out_Len, St);
         Check ("RFC 7541 Huffman decodes 'no-cache'",
                St = Ok and then Str_Eq (Dst, Out_Len, "no-cache"));

         Decode_Huffman (Bad_Pad, Dst, Out_Len, St);
         Check ("RFC 7541 Huffman rejects non-EOS zero padding", St /= Ok);
      end;

      --  4. QPACK Request & Response Field Section encode/decode round-trip
      declare
         Buf : Byte_Array (1 .. 256);
         W   : Natural;
         Dec : Decoded_Headers;
         St  : Status_Code;
      begin
         Encode_Request_Headers ("GET", "https", "localhost:4433", "/api/v1/ping", "u=1, i",
                                 Buf, W, St);
         Check ("QPACK Encode_Request_Headers succeeds", St = Ok and then W >= 10);

         Decode_Field_Section (Buf (1 .. W), Dec, St);
         Check ("QPACK Decode_Field_Section recovers all request headers and priority",
                St = Ok
                and then Dec.Has_Method and then Str_Eq (Dec.Method, Dec.Method_Len, "GET")
                and then Dec.Has_Scheme and then Str_Eq (Dec.Scheme, Dec.Scheme_Len, "https")
                and then Dec.Has_Authority
                and then Str_Eq (Dec.Authority, Dec.Authority_Len, "localhost:4433")
                and then Dec.Has_Path and then Str_Eq (Dec.Path, Dec.Path_Len, "/api/v1/ping")
                and then Dec.Has_Priority and then Str_Eq (Dec.Priority, Dec.Priority_Len, "u=1, i"));

         Encode_Response_Headers (200, 18, Buf, W, St);
         Check ("QPACK Encode_Response_Headers(200) succeeds", St = Ok and then W >= 10);

         Decode_Field_Section (Buf (1 .. W), Dec, St);
         Check ("QPACK Decode_Field_Section recovers :status 200 + 4 response headers",
                St = Ok and then Dec.Has_Status and then Dec.Status_Code = 200
                and then Dec.Count = 4);
      end;

      --  5. HTTP/3 Control Stream Init, SETTINGS validation, GREASE, GOAWAY, PRIORITY_UPDATE
      declare
         Ctrl_Buf : Byte_Array (1 .. 64);
         Ctrl_W   : Natural;
         Hdr      : H3_Frame_Header;
         HC       : Natural;
         Cfg_Out  : H3_Settings;
         St       : Status_Code;
         Bad_H2   : constant Byte_Array (1 .. 2) := [16#02#, 16#01#];
         Dup_Set  : constant Byte_Array (1 .. 4) := [16#01#, 16#00#, 16#01#, 16#00#];
         Go_Buf   : Byte_Array (1 .. 16);
         Go_W     : Natural;
         Pu_Buf   : Byte_Array (1 .. 32);
         Pu_W     : Natural;
      begin
         Encode_Control_Stream_Init (Default_H3_Settings, Ctrl_Buf, Ctrl_W, St);
         Check ("HTTP/3 Control Stream Init starts with stream type 0x00",
                St = Ok and then Ctrl_W >= 6 and then Ctrl_Buf (1) = 16#00#);

         Decode_Frame_Header (Ctrl_Buf, 2, Ctrl_W, Hdr, HC, St);
         Check ("HTTP/3 Control Stream contains valid SETTINGS frame",
                St = Ok and then Hdr.Frame_Type = H3_Frame_Settings
                and then Natural (Hdr.Payload_Len) = Ctrl_W - 1 - HC);

         Decode_Settings_Payload (Ctrl_Buf, 2 + HC, Ctrl_W, Cfg_Out, St);
         Check ("HTTP/3 SETTINGS payload round-trips QPACK=0 and H3_DATAGRAM=1",
                St = Ok
                and then Cfg_Out.QPACK_Max_Table_Capacity = 0
                and then Cfg_Out.QPACK_Blocked_Streams = 0
                and then Cfg_Out.H3_Datagram);

         Decode_Settings_Payload (Bad_H2, 1, 2, Cfg_Out, St);
         Check ("HTTP/3 SETTINGS rejects forbidden HTTP/2 setting 0x02", St /= Ok);

         Decode_Settings_Payload (Dup_Set, 1, 4, Cfg_Out, St);
         Check ("HTTP/3 SETTINGS rejects duplicate setting identifier", St /= Ok);

         Check ("HTTP/3 GREASE identifier formula 0x1F*N + 0x21 verified",
                Is_Grease_ID (16#21#) and then Is_Grease_ID (16#40#)
                and then not Is_Grease_ID (H3_Frame_Settings));

         Encode_Goaway_Frame (4, Go_Buf, Go_W, St);
         Decode_Frame_Header (Go_Buf, 1, Go_W, Hdr, HC, St);
         Check ("HTTP/3 GOAWAY frame encodes/decodes Stream ID 4",
                St = Ok and then Hdr.Frame_Type = H3_Frame_Goaway
                and then Go_Buf (1 + HC) = 4);

         Encode_Priority_Update_Frame (8, (Urgency => 1, Incremental => True), Pu_Buf, Pu_W, St);
         Decode_Frame_Header (Pu_Buf, 1, Pu_W, Hdr, HC, St);
         Check ("RFC 9218 PRIORITY_UPDATE frame encodes/decodes type 0xF0700",
                St = Ok and then Hdr.Frame_Type = H3_Frame_Priority_Update_Req);
      end;

      --  6. RFC 9218 Parse_Priority_Header & Handle_H3_Request end-to-end
      declare
         P1_S       : constant String := "u=0, i";
         P1_B       : Byte_Array (1 .. 16) := [others => 0];
         P2_S       : constant String := "i=?0, u=6";
         P2_B       : Byte_Array (1 .. 16) := [others => 0];
         Prio       : H3_Priority;
         Req_Q      : Byte_Array (1 .. 128);
         Req_QW     : Natural;
         Req_F      : Byte_Array (1 .. 256);
         Req_FW     : Natural;
         Resp       : Byte_Array (1 .. 512);
         Resp_L     : Natural;
         Ok_H       : Boolean;
         Hdr1, Hdr2 : H3_Frame_Header;
         HC1, HC2   : Natural;
         Dec_R      : Decoded_Headers;
         St         : Status_Code;
      begin
         for I in P1_S'Range loop
            P1_B (I) := Byte (Character'Pos (P1_S (I)));
         end loop;
         Parse_Priority_Header (P1_B, P1_S'Length, Prio);
         Check ("RFC 9218 Parse_Priority_Header parses 'u=0, i'",
                Prio.Urgency = 0 and then Prio.Incremental);

         for I in P2_S'Range loop
            P2_B (I) := Byte (Character'Pos (P2_S (I)));
         end loop;
         Parse_Priority_Header (P2_B, P2_S'Length, Prio);
         Check ("RFC 9218 Parse_Priority_Header parses 'i=?0, u=6'",
                Prio.Urgency = 6 and then not Prio.Incremental);

         Encode_Request_Headers ("GET", "https", "localhost", "/spark-h3", "u=1, i",
                                 Req_Q, Req_QW, St);
         Encode_H3_Frame (H3_Frame_Headers, Req_Q (1 .. Req_QW), Req_F, Req_FW, St);
         Handle_H3_Request (Req_F (1 .. Req_FW), Prio, Resp, Resp_L, Ok_H);
         Check ("Handle_H3_Request handles GET /spark-h3 and extracts priority u=1, i",
                Ok_H and then Prio.Urgency = 1 and then Prio.Incremental);

         Decode_Frame_Header (Resp, 1, Resp_L, Hdr1, HC1, St);
         Check ("HTTP/3 response starts with HEADERS frame",
                St = Ok and then Hdr1.Frame_Type = H3_Frame_Headers);

         Decode_Field_Section (Resp (1 + HC1 .. HC1 + Natural (Hdr1.Payload_Len)), Dec_R, St);
         Check ("HTTP/3 response HEADERS decodes :status 200",
                St = Ok and then Dec_R.Has_Status and then Dec_R.Status_Code = 200);

         Decode_Frame_Header (Resp, 1 + HC1 + Natural (Hdr1.Payload_Len), Resp_L, Hdr2, HC2, St);
         Check ("HTTP/3 response DATA frame contains 'ECHO: /spark-h3'",
                St = Ok and then Hdr2.Frame_Type = H3_Frame_Data
                and then Str_Eq
                  (Resp (1 + HC1 + Natural (Hdr1.Payload_Len) + HC2 .. Resp_L),
                   Natural (Hdr2.Payload_Len),
                   "ECHO: /spark-h3"));
      end;

      --  7. RFC 9218 Stream Priority Scheduler in Sparquic.Stream
      declare
         M                : Stream_Manager := Default_Stream_Manager;
         Idx_Lo, Idx_Hi, Idx_Inc1, Idx_Inc2 : Stream_Index;
         St               : Status_Code;
         P_Fnd            : Boolean;
         Payload          : constant Byte_Array (1 .. 20) := [others => 16#41#];
         Found            : Boolean;
         SID1, SID2, SID3 : VarInt_Value;
         Off              : VarInt_Value;
         Out_B            : Byte_Array (1 .. 64);
         Out_L            : Natural;
         Is_F             : Boolean;
      begin
         Init_Pool (Shared_Pool);
         Open_Stream (M, Shared_Pool, 0, Idx_Lo, St);
         Write_Send (M, Shared_Pool, Idx_Lo, Payload, False, St);
         Set_Stream_Priority (M, 0, 6, False, P_Fnd);

         Open_Stream (M, Shared_Pool, 4, Idx_Hi, St);
         Write_Send (M, Shared_Pool, Idx_Hi, Payload, True, St);
         Set_Stream_Priority (M, 4, 0, False, P_Fnd);

         Next_Tx_Frame (M, Shared_Pool, 20, Found, SID1, Off, Out_B, Out_L, Is_F);
         Check ("RFC 9218 scheduler transmits urgency=0 stream 4 before urgency=6 stream 0",
                Found and then SID1 = 4);

         Open_Stream (M, Shared_Pool, 8, Idx_Inc1, St);
         Write_Send (M, Shared_Pool, Idx_Inc1, Payload, False, St);
         Set_Stream_Priority (M, 8, 2, True, P_Fnd);

         Open_Stream (M, Shared_Pool, 12, Idx_Inc2, St);
         Write_Send (M, Shared_Pool, Idx_Inc2, Payload, False, St);
         Set_Stream_Priority (M, 12, 2, True, P_Fnd);

         Next_Tx_Frame (M, Shared_Pool, 10, Found, SID2, Off, Out_B, Out_L, Is_F);
         Next_Tx_Frame (M, Shared_Pool, 10, Found, SID3, Off, Out_B, Out_L, Is_F);
         Check ("RFC 9218 incremental streams 8 and 12 interleave round-robin",
                SID2 /= SID3 and then (SID2 = 8 or else SID2 = 12)
                and then (SID3 = 8 or else SID3 = 12));
      end;

      --  8. Phase 5: NIST P-256 (secp256r1) ECDHE Key Exchange, HRR, & Connection_Stats
      declare
         Priv_A   : constant P256_Scalar :=
           [16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#, 16#88#,
            16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#, 16#FF#, 16#01#,
            16#23#, 16#45#, 16#67#, 16#89#, 16#AB#, 16#CD#, 16#EF#, 16#10#,
            16#32#, 16#54#, 16#76#, 16#98#, 16#BA#, 16#DC#, 16#FE#, 16#07#];
         Priv_B   : constant P256_Scalar :=
           [16#21#, 16#43#, 16#65#, 16#87#, 16#A9#, 16#CB#, 16#ED#, 16#0F#,
            16#12#, 16#34#, 16#56#, 16#78#, 16#9A#, 16#BC#, 16#DE#, 16#F0#,
            16#09#, 16#87#, 16#65#, 16#43#, 16#21#, 16#FE#, 16#DC#, 16#BA#,
            16#13#, 16#24#, 16#35#, 16#46#, 16#57#, 16#68#, 16#79#, 16#8A#];
         Pub_A    : P256_Public_Point;
         Pub_B    : P256_Public_Point;
         Bad_Pub  : P256_Public_Point;
         Sec_AB   : P256_Coord;
         Sec_BA   : P256_Coord;
         St_AB, St_BA, St_Bad : Status_Code;
         HRR_Buf  : Byte_Array (1 .. 128) := [others => 0];
         HRR_W    : Natural;
         HRR_St   : Status_Code;
         MH_Buf   : Byte_Array (1 .. 64);
         MH_Len   : Natural;
         SH_P256  : Byte_Array (1 .. 256) := [others => 0];
         SH_W     : Natural;
         Dummy_CH : constant Byte_Array (1 .. 16) := [others => 16#AB#];
         Conn     : QUIC_Connection := Empty_Connection;
         Stats    : Connection_Stats;
      begin
         Derive_Public_Point (Priv_A, Pub_A);
         Derive_Public_Point (Priv_B, Pub_B);
         Check ("P-256 Derive_Public_Point produces valid on-curve uncompressed points",
                Is_Valid_Public_Point (Pub_A) and then Is_Valid_Public_Point (Pub_B));

         ECDH_Shared_Secret (Priv_A, Pub_B, Sec_AB, St_AB);
         ECDH_Shared_Secret (Priv_B, Pub_A, Sec_BA, St_BA);
         Check ("P-256 ECDHE shared secret symmetry: ECDH(a, b*G) == ECDH(b, a*G)",
                St_AB = Ok and then St_BA = Ok and then Sec_AB = Sec_BA);

         Bad_Pub := Pub_B;
         Bad_Pub (65) := Bad_Pub (65) xor 16#01#;
         ECDH_Shared_Secret (Priv_A, Bad_Pub, Sec_AB, St_Bad);
         Check ("P-256 ECDHE rejects off-curve peer public point",
                not Is_Valid_Public_Point (Bad_Pub) and then St_Bad /= Ok);

         Encode_Hello_Retry_Request (AEAD_AES_128_GCM, Group_X25519, HRR_Buf, 1, HRR_W, HRR_St);
         Check ("RFC 8446 HelloRetryRequest encodes 56B with exact HRR sentinel Random",
                HRR_St = Ok and then HRR_W = 56
                and then Is_Hello_Retry_Request (HRR_Buf (7 .. 38)));

         Build_HRR_Message_Hash (Dummy_CH, False, MH_Buf, MH_Len);
         Check ("RFC 8446 §4.4.1 Build_HRR_Message_Hash(SHA-256) produces 36B [0xFE,0,0,32||H]",
                MH_Len = 36 and then MH_Buf (1) = HS_Message_Hash and then MH_Buf (4) = 32);

         Build_HRR_Message_Hash (Dummy_CH, True, MH_Buf, MH_Len);
         Check ("RFC 8446 §4.4.1 Build_HRR_Message_Hash(SHA-384) produces 52B [0xFE,0,0,48||H]",
                MH_Len = 52 and then MH_Buf (1) = HS_Message_Hash and then MH_Buf (4) = 48);

         Encode_Server_Hello_P256
           (Zero_Random, Pub_A, AEAD_AES_128_GCM, SH_P256, 1, SH_W, HRR_St);
         Check ("TLS 1.3 Encode_Server_Hello_P256 encodes 123B secp256r1 ServerHello",
                HRR_St = Ok and then SH_W = 123 and then SH_P256 (1) = HS_Server_Hello);

         Conn.State            := QUIC_Established;
         Conn.Negotiated_Proto := ALPN_H3;
         Conn.Bytes_Received   := 12345;
         Conn.Bytes_Sent       := 67890;
         Stats := Get_Stats (Conn);
         Check ("Connection_Stats Get_Stats reports State, ALPN, CC_Algo, Bytes, CWND, MTU",
                Stats.State = QUIC_Established
                and then Stats.Negotiated_Proto = ALPN_H3
                and then Stats.CC_Algo = CC_CUBIC
                and then Stats.Bytes_Received = 12345
                and then Stats.Bytes_Sent = 67890
                and then Stats.Path_MTU = 1200);
      end;

      --  9. Production Readiness: 2-RTT HRR Session-ID Echo, OCSP, mTLS CertReq, Streaming H3,
      --     Static Path Traversal Defense, Prometheus /metrics, & Retx Slice Coalescing
      declare
         SID_32    : constant Session_ID_Bytes := [others => 16#5A#];
         HRR_88    : Byte_Array (1 .. 128) := [others => 0];
         HRR_W2    : Natural;
         Cert_Fake : constant Byte_Array (1 .. 32) := [others => 16#30#];
         OCSP_Fake : constant Byte_Array (1 .. 24) := [others => 16#A0#];
         Cert_Msg  : Byte_Array (1 .. 256) := [others => 0];
         Cert_W    : Natural;
         CR_Msg    : Byte_Array (1 .. 64) := [others => 0];
         CR_W      : Natural;
         St        : Status_Code;
         Clean_P   : Byte_Array (1 .. 128);
         Clean_L   : Natural;
         Safe_P    : Boolean;
         Root_P    : constant Byte_Array (1 .. 1) := [Character'Pos ('/')];
         Trav_P    : constant Byte_Array (1 .. 13) :=
           [Character'Pos ('/'), Character'Pos ('.'), Character'Pos ('.'),
            Character'Pos ('/'), Character'Pos ('e'), Character'Pos ('t'),
            Character'Pos ('c'), Character'Pos ('/'), Character'Pos ('h'),
            Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
            Character'Pos ('s')];
         JS_P      : constant Byte_Array (1 .. 7) :=
           [Character'Pos ('/'), Character'Pos ('a'), Character'Pos ('p'),
            Character'Pos ('p'), Character'Pos ('.'), Character'Pos ('j'),
            Character'Pos ('s')];
         Prom_Buf  : Byte_Array (1 .. 1200);
         Prom_Len  : Natural;
         Seen_Set  : Boolean := False;
         Ctrl_In   : Byte_Array (1 .. 64);
         Ctrl_In_W : Natural;
         Ctrl_Ev   : H3_Control_Events;
         Post_Hdr  : Byte_Array (1 .. 128);
         Post_HW   : Natural;
         Post_Frm  : Byte_Array (1 .. 256);
         Post_FW   : Natural;
         Start_Inf : H3_Request_Start_Info;
         Chunk_In  : constant Byte_Array (1 .. 16) :=
           [16#00#, 16#04#, 65, 66, 67, 68, others => 0];
         Rem_B     : U64 := 0;
         Body_Out  : Datagram_Buffer;
         Body_Len  : Natural;
         PErr      : U64;
         SM        : Stream_Manager := Default_Stream_Manager;
         SIdx      : Stream_Index;
         SData     : constant Byte_Array (1 .. 200) := [others => 16#77#];
         Fnd_Tx    : Boolean;
         Tx_SID    : VarInt_Value;
         Tx_Off    : VarInt_Value;
         Tx_Buf    : Byte_Array (1 .. 256);
         Tx_Len    : Natural;
         Tx_Fin    : Boolean;
      begin
         Encode_Hello_Retry_Request
           (AEAD_AES_128_GCM, Group_X25519, HRR_88, 1, HRR_W2, St, SID_32, 32);
         Check ("2-RTT HRR echoes 32B legacy_session_id (88B total)",
                St = Ok and then HRR_W2 = 88 and then HRR_88 (39) = 32
                and then HRR_88 (40) = 16#5A# and then HRR_88 (71) = 16#5A#);

         Encode_Certificate_With_OCSP (Cert_Fake, True, OCSP_Fake, Cert_Msg, 1, Cert_W, St);
         Check ("TLS 1.3 Encode_Certificate_With_OCSP staples status_request (0x0005)",
                St = Ok and then Cert_W = 13 + 32 + 8 + 24
                and then Cert_Msg (1) = HS_Certificate);

         Encode_Certificate_Request (CR_Msg, 1, CR_W, St);
         Check ("TLS 1.3 Encode_Certificate_Request encodes 21B mTLS request (0x0D)",
                St = Ok and then CR_W = 21 and then CR_Msg (1) = HS_Certificate_Request);

         Sanitize_Static_Path (Root_P, 1, Clean_P, Clean_L, Safe_P);
         Check ("Sanitize_Static_Path maps '/' -> 'index.html'",
                Safe_P and then Str_Eq (Clean_P, Clean_L, "index.html")
                and then Detect_MIME_Type (Clean_P, Clean_L) = "text/html;charset=utf-8");

         Sanitize_Static_Path (Trav_P, Trav_P'Length, Clean_P, Clean_L, Safe_P);
         Check ("Sanitize_Static_Path blocks '/../etc/hosts' path traversal",
                not Safe_P and then Clean_L = 0);

         Sanitize_Static_Path (JS_P, JS_P'Length, Clean_P, Clean_L, Safe_P);
         Check ("Sanitize_Static_Path + Detect_MIME_Type maps '/app.js' -> application/javascript",
                Safe_P and then Str_Eq (Clean_P, Clean_L, "app.js")
                and then Detect_MIME_Type (Clean_P, Clean_L) = "application/javascript");

         Format_Prometheus_Metrics (100, 200, 10, 2, 0, 0, 0, 0, 0, 0, 0, Prom_Buf, Prom_Len);
         Check ("Format_Prometheus_Metrics emits valid non-empty Prometheus exposition",
                Prom_Len > 200 and then Prom_Buf (1) = Character'Pos ('#'));

         Encode_Control_Stream_Init (Default_H3_Settings, Ctrl_In, Ctrl_In_W, St);
         declare
            Ctrl_Pay : Byte_Array (1 .. 64) := [others => 0];
         begin
            for K in 1 .. Ctrl_In_W - 1 loop
               Ctrl_Pay (K) := Ctrl_In (1 + K);
            end loop;
            Process_Control_Stream_Bytes (Ctrl_Pay (1 .. Ctrl_In_W - 1), Seen_Set, Ctrl_Ev);
         end;
         Check ("Process_Control_Stream_Bytes validates first SETTINGS frame cleanly",
                Seen_Set and then Ctrl_Ev.Got_Settings and then Ctrl_Ev.Error_Code = 0);

         Seen_Set := False;
         Encode_Goaway_Frame (4, Ctrl_In, Ctrl_In_W, St);
         Process_Control_Stream_Bytes (Ctrl_In (1 .. Ctrl_In_W), Seen_Set, Ctrl_Ev);
         Check ("Process_Control_Stream_Bytes rejects GOAWAY before SETTINGS (H3_Missing_Settings)",
                Ctrl_Ev.Error_Code = H3_Missing_Settings);

         Encode_Request_Headers ("POST", "https", "localhost", "/upload", "u=2",
                                 Post_Hdr, Post_HW, St);
         Encode_H3_Frame (H3_Frame_Headers, Post_Hdr (1 .. Post_HW), Post_Frm, Post_FW, St);
         Inspect_H3_Request_Start (Post_Frm (1 .. Post_FW), Start_Inf);
         Check ("Inspect_H3_Request_Start detects POST /upload streaming request",
                Start_Inf.Valid and then Start_Inf.Is_Post_Put
                and then Str_Eq (Start_Inf.Path, Start_Inf.Path_Len, "/upload"));

         Parse_H3_Body_Chunk (Chunk_In (1 .. 6), Rem_B, Body_Out, Body_Len, PErr);
         Check ("Parse_H3_Body_Chunk extracts 4B streaming DATA payload with 0 error",
                PErr = 0 and then Rem_B = 0 and then Body_Len = 4
                and then Str_Eq (Body_Out, Body_Len, "ABCD"));

         Init_Pool (Shared_Pool);
         Open_Stream (SM, Shared_Pool, 0, SIdx, St);
         Write_Send (SM, Shared_Pool, SIdx, SData, True, St);
         Next_Tx_Frame (SM, Shared_Pool, 100, Fnd_Tx, Tx_SID, Tx_Off, Tx_Buf, Tx_Len, Tx_Fin);
         Next_Tx_Frame (SM, Shared_Pool, 100, Fnd_Tx, Tx_SID, Tx_Off, Tx_Buf, Tx_Len, Tx_Fin);
         Queue_Retransmit (SM, 0, 0, 100, False);
         Queue_Retransmit (SM, 0, 100, 100, True);
         Check ("Queue_Retransmit coalesces adjacent [0..100)+[100..200) into 1 Retx entry",
                SM.Retx (1).Active
                and then not SM.Retx (2).Active
                and then SM.Retx (1).Length = 200
                and then SM.Retx (1).Is_Fin);
      end;

      --  10. Adversarial Deterministic Fuzz Suite (120,000 mutated inputs across 6 parsers)
      declare
         Seed       : U64 := 16#9E37_79B9_7F4A_7C15#;
         Fuzz_Buf   : Byte_Array (1 .. 256) := [others => 0];
         LH_Out     : Long_Header_Info;
         SH_Out     : Short_Header_Info;
         F_Out      : Frame_Info;
         Cons       : Natural;
         PErr       : U64;
         St         : Status_Code;
         Huff_Out   : Byte_Array (1 .. 256);
         Huff_Len   : Natural;
         Dec_H      : Decoded_Headers;
         Req_Inf    : H3_Request_Start_Info;
         Body_Out   : Datagram_Buffer;
         Body_Len   : Natural;
         Rem_B      : U64;
         Seen_S     : Boolean;
         Ctrl_E     : H3_Control_Events;
         CRand      : Random_Bytes;
         CSID       : Session_ID_Bytes;
         CSID_L     : Session_ID_Length;
         CKex       : Key_Exchange_Group;
         CX         : Sparquic.X25519.X25519_Key;
         CP         : P256_Public_Point;
         Hybrid     : Hybrid_Client_Share;
         Need_H     : Boolean;
         H_Grp      : U16;
         TParams    : Transport_Params;
         Neg_A      : AEAD_Algorithm;
         S_Ed, S_P, S_R, W_O, Off_A : Boolean;
         SHost      : SNI_Host_Bytes;
         SLen       : SNI_Host_Length;
         MALPN      : Negotiated_ALPN;
         Total_Runs : Natural := 0;

         function Next_Rand return U64 is
         begin
            Seed := Seed xor (Seed / (2 ** 12));
            Seed := Seed xor (Seed * (2 ** 25));
            Seed := Seed xor (Seed / (2 ** 27));
            return Seed * 16#2545_F491_4F6C_DD1D#;
         end Next_Rand;
      begin
         for Iter in 1 .. 20_000 loop
            declare
               R   : U64 := Next_Rand;
               Len : constant Positive := 1 + Natural (R mod 256);
            begin
               for K in 1 .. 8 loop
                  R := Next_Rand;
                  declare
                     Pos : constant Positive := 1 + Natural ((R / 256) mod U64 (Len));
                  begin
                     Fuzz_Buf (Pos) := Byte (R and 16#FF#);
                  end;
               end loop;

               --  1. QUIC Long & Short Header decoders
               Decode_Long_Header_Greased (Fuzz_Buf, 1, Len, LH_Out, Cons, St);
               Decode_Short_Header_Greased (Fuzz_Buf, 1, Len, 8, SH_Out, Cons, St);

               --  2. QUIC Frame decoder (all RFC 9000 + RFC 9221 frame types)
               Decode_Frame_Ex (Fuzz_Buf, 1, Len, F_Out, Cons, PErr, St);

               --  3. TLS 1.3 ClientHello + SNI + OCSP + HRR + TransportParams decoder
               Decode_Client_Hello_KEX
                 (Fuzz_Buf, 1, Len, CRand, CSID, CSID_L, CKex, CX, CP, Hybrid, True, Need_H, H_Grp,
                  TParams, Neg_A, S_Ed, S_P, S_R, SHost, SLen, W_O, Off_A, MALPN, Cons, St);

               --  4. QPACK Huffman & Field Section decoders
               Decode_Huffman (Fuzz_Buf (1 .. Natural'Min (Len, 64)), Huff_Out, Huff_Len, St);
               Decode_Field_Section (Fuzz_Buf (1 .. Len), Dec_H, St);

               --  5. HTTP/3 Request Start & Streaming Body Chunk parsers
               Inspect_H3_Request_Start (Fuzz_Buf (1 .. Len), Req_Inf);
               Rem_B := U64 (Iter mod 17);
               Parse_H3_Body_Chunk (Fuzz_Buf (1 .. Len), Rem_B, Body_Out, Body_Len, PErr);

               --  6. HTTP/3 Control Stream parser
               Seen_S := (Iter mod 2) = 0;
               Process_Control_Stream_Bytes (Fuzz_Buf (1 .. Len), Seen_S, Ctrl_E);

               Total_Runs := Total_Runs + 6;
            end;
         end loop;

         Check ("120,000 adversarial fuzz inputs across QUIC/TLS1.3/QPACK/HTTP3 completed safely",
                Total_Runs = 120_000);
      end;

      --  11. Audit Regression Suite: Stream Limits, 1-Byte HTTP/3 Incremental Reassembly & openat Symlink Defense
      declare
         Bad_Cfg  : Server_App_Config := Default_Server_App_Config;
         Ctrl_Full : Byte_Array (1 .. 64) := [others => 0];
         Ctrl_Len  : Natural;
         Seen_Inc  : Boolean := False;
         Ctrl_Acc  : Byte_Array (1 .. 64) := [others => 0];
         Acc_Len   : Natural := 0;
         Ctrl_Ev   : H3_Control_Events;
         Cons_N    : Natural;
         Got_Set   : Boolean := False;
         Hdr_B     : Byte_Array (1 .. 128);
         Hdr_W     : Natural;
         Frm_B     : Byte_Array (1 .. 160);
         Frm_W     : Natural;
         Req_Acc   : Byte_Array (1 .. 160) := [others => 0];
         Req_Info  : H3_Request_Start_Info;
         St        : Status_Code;

         function C_Read_WWW_File
           (WWW_Root  : Interfaces.C.Strings.chars_ptr;
            Rel_Path  : System.Address;
            Path_Len  : Interfaces.C.int;
            Offset    : Interfaces.Unsigned_64;
            Out_Buf   : System.Address;
            Max_Len   : Interfaces.C.int;
            Out_Read  : System.Address;
            Out_Total : System.Address) return Interfaces.C.int
         with Import => True, Convention => C, External_Name => "quic_read_www_file";

         function C_System (Cmd : Interfaces.C.Strings.chars_ptr) return Interfaces.C.int
         with Import => True, Convention => C, External_Name => "system";
      begin
         Check ("Default stream concurrency matches 32-slot capacity and 1000ms drain period",
                Default_Server_App_Config.Initial_Max_Streams_Bidi = App_Max_Streams_Per_Conn
                and then Default_Server_App_Config.Initial_Max_Streams_Uni = App_Max_Streams_Per_Conn
                and then Default_Server_App_Config.Drain_Period_Ms = 1_000);
         Bad_Cfg.Initial_Max_Streams_Bidi := 100;
         Check ("Is_Valid_Server_Config rejects Initial_Max_Streams_Bidi > App_Max_Streams_Per_Conn (32)",
                not Is_Valid_Server_Config (Bad_Cfg));

         --  1-byte incremental HTTP/3 SETTINGS + PRIORITY_UPDATE control stream reassembly
         Encode_Control_Stream_Init (Default_H3_Settings, Ctrl_Full, Ctrl_Len, St);
         for B_Idx in 2 .. Ctrl_Len loop
            Acc_Len := Acc_Len + 1;
            Ctrl_Acc (Acc_Len) := Ctrl_Full (B_Idx);
            Process_Control_Stream_Incremental
              (Ctrl_Acc (1 .. Acc_Len), Seen_Inc, Ctrl_Ev, Cons_N);
            if Ctrl_Ev.Got_Settings then
               Got_Set := True;
            end if;
            if Cons_N > 0 then
               declare
                  Rem_L : constant Natural := Acc_Len - Cons_N;
               begin
                  for J in 1 .. Rem_L loop
                     Ctrl_Acc (J) := Ctrl_Acc (Cons_N + J);
                  end loop;
                  Acc_Len := Rem_L;
               end;
            end if;
         end loop;
         Check ("1-byte incremental HTTP/3 control stream reassembles SETTINGS cleanly",
                Got_Set and then Seen_Inc and then Acc_Len = 0 and then Ctrl_Ev.Error_Code = 0);

         --  1-byte incremental HTTP/3 HEADERS request start reassembly
         Encode_Request_Headers ("GET", "https", "localhost", "/healthz", "u=1", Hdr_B, Hdr_W, St);
         Encode_H3_Frame (H3_Frame_Headers, Hdr_B (1 .. Hdr_W), Frm_B, Frm_W, St);
         for B_Idx in 1 .. Frm_W loop
            Req_Acc (B_Idx) := Frm_B (B_Idx);
            Inspect_H3_Request_Start (Req_Acc (1 .. B_Idx), Req_Info);
            if B_Idx < Frm_W then
               exit when Req_Info.Valid or else Req_Info.Proto_Error /= 0;
            end if;
         end loop;
         Check ("1-byte incremental HTTP/3 HEADERS reassembles GET /healthz on final byte",
                Req_Info.Valid and then Req_Info.Proto_Error = 0
                and then Str_Eq (Req_Info.Path, Req_Info.Path_Len, "/healthz"));

         --  Component-wise openat + O_NOFOLLOW + O_NONBLOCK (or Win32 reparse/disk guard) blocks escapes & devices
         if GNAT.OS_Lib.Directory_Separator = '\' then
            declare
               Win_Root : constant String := "spark_www_win_test";
               Win_Sub  : constant String := "spark_www_win_test\sub";
               Win_File : constant String := "spark_www_win_test\sub\hello.txt";
               SIO_F    : Ada.Streams.Stream_IO.File_Type;
               Payload  : constant Ada.Streams.Stream_Element_Array (1 .. 7) :=
                 [Character'Pos ('S'), Character'Pos ('A'), Character'Pos ('F'),
                  Character'Pos ('E'), Character'Pos ('_'), Character'Pos ('O'),
                  Character'Pos ('K')];
               Root_C   : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Win_Root);
               Good_Rel : constant Byte_Array (1 .. 13) :=
                 [Character'Pos ('s'), Character'Pos ('u'), Character'Pos ('b'), Character'Pos ('/'),
                  Character'Pos ('h'), Character'Pos ('e'), Character'Pos ('l'), Character'Pos ('l'),
                  Character'Pos ('o'), Character'Pos ('.'), Character'Pos ('t'), Character'Pos ('x'),
                  Character'Pos ('t')];
               Trav_Rel : constant Byte_Array (1 .. 13) :=
                 [Character'Pos ('.'), Character'Pos ('.'), Character'Pos ('/'), Character'Pos ('s'),
                  Character'Pos ('e'), Character'Pos ('c'), Character'Pos ('r'), Character'Pos ('e'),
                  Character'Pos ('t'), Character'Pos ('.'), Character'Pos ('t'), Character'Pos ('x'),
                  Character'Pos ('t')];
               Bsl_Rel  : constant Byte_Array (1 .. 13) :=
                 [Character'Pos ('s'), Character'Pos ('u'), Character'Pos ('b'), Character'Pos ('\'),
                  Character'Pos ('h'), Character'Pos ('e'), Character'Pos ('l'), Character'Pos ('l'),
                  Character'Pos ('o'), Character'Pos ('.'), Character'Pos ('t'), Character'Pos ('x'),
                  Character'Pos ('t')];
               Dev_Rel  : constant Byte_Array (1 .. 3) :=
                 [Character'Pos ('N'), Character'Pos ('U'), Character'Pos ('L')];
               Out_Buf  : Byte_Array (1 .. 64) := [others => 0];
               Out_Read : aliased Interfaces.C.int := 0;
               Out_Tot  : aliased Interfaces.Unsigned_64 := 0;
               Rc_Good, Rc_Trav, Rc_Bsl, Rc_Dev : Interfaces.C.int;
               use type Interfaces.C.int;
            begin
               if Ada.Directories.Exists (Win_Root) then
                  Ada.Directories.Delete_Tree (Win_Root);
               end if;
               Ada.Directories.Create_Path (Win_Sub);
               Ada.Streams.Stream_IO.Create (SIO_F, Ada.Streams.Stream_IO.Out_File, Win_File);
               Ada.Streams.Stream_IO.Write (SIO_F, Payload);
               Ada.Streams.Stream_IO.Close (SIO_F);

               Rc_Good := C_Read_WWW_File
                 (Root_C, Good_Rel (1)'Address, 13, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_Trav := C_Read_WWW_File
                 (Root_C, Trav_Rel (1)'Address, 13, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_Bsl := C_Read_WWW_File
                 (Root_C, Bsl_Rel (1)'Address, 13, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_Dev := C_Read_WWW_File
                 (Root_C, Dev_Rel (1)'Address, 3, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);

               Interfaces.C.Strings.Free (Root_C);
               if Ada.Directories.Exists (Win_Root) then
                  Ada.Directories.Delete_Tree (Win_Root);
               end if;

               Check ("quic_read_www_file serves regular nested file via confined traversal",
                      Rc_Good = 0 and then Str_Eq (Out_Buf, 7, "SAFE_OK"));
               Check ("quic_read_www_file blocks relative traversal & backslash escapes",
                      Rc_Trav /= 0 and then Rc_Bsl /= 0);
               Check ("quic_read_www_file rejects Win32 character device NUL via FILE_TYPE_DISK",
                      Rc_Dev /= 0);
            end;
         else
            declare
               Setup_Cmd : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String
                 ("rm -rf /tmp/spark_www_test /tmp/spark_www_secret && "
                  & "mkdir -p /tmp/spark_www_test/sub /tmp/spark_www_secret && "
                  & "printf 'SAFE_OK' > /tmp/spark_www_test/sub/hello.txt && "
                  & "printf 'TOP_SECRET' > /tmp/spark_www_secret/leak.txt && "
                  & "ln -s /tmp/spark_www_secret /tmp/spark_www_test/symdir && "
                  & "ln -s /tmp/spark_www_secret/leak.txt /tmp/spark_www_test/symfile.txt && "
                  & "mkfifo /tmp/spark_www_test/hang.fifo");
               Clean_Cmd : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String
                 ("rm -rf /tmp/spark_www_test /tmp/spark_www_secret");
               Root_C    : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String ("/tmp/spark_www_test");
               Good_Rel  : constant Byte_Array (1 .. 13) :=
                 [Character'Pos ('s'), Character'Pos ('u'), Character'Pos ('b'), Character'Pos ('/'),
                  Character'Pos ('h'), Character'Pos ('e'), Character'Pos ('l'), Character'Pos ('l'),
                  Character'Pos ('o'), Character'Pos ('.'), Character'Pos ('t'), Character'Pos ('x'),
                  Character'Pos ('t')];
               Sym_Dir   : constant Byte_Array (1 .. 15) :=
                 [Character'Pos ('s'), Character'Pos ('y'), Character'Pos ('m'), Character'Pos ('d'),
                  Character'Pos ('i'), Character'Pos ('r'), Character'Pos ('/'), Character'Pos ('l'),
                  Character'Pos ('e'), Character'Pos ('a'), Character'Pos ('k'), Character'Pos ('.'),
                  Character'Pos ('t'), Character'Pos ('x'), Character'Pos ('t')];
               Sym_File  : constant Byte_Array (1 .. 11) :=
                 [Character'Pos ('s'), Character'Pos ('y'), Character'Pos ('m'), Character'Pos ('f'),
                  Character'Pos ('i'), Character'Pos ('l'), Character'Pos ('e'), Character'Pos ('.'),
                  Character'Pos ('t'), Character'Pos ('x'), Character'Pos ('t')];
               Fifo_Rel  : constant Byte_Array (1 .. 9) :=
                 [Character'Pos ('h'), Character'Pos ('a'), Character'Pos ('n'), Character'Pos ('g'),
                  Character'Pos ('.'), Character'Pos ('f'), Character'Pos ('i'), Character'Pos ('f'),
                  Character'Pos ('o')];
               Out_Buf   : Byte_Array (1 .. 64) := [others => 0];
               Out_Read  : aliased Interfaces.C.int := 0;
               Out_Tot   : aliased Interfaces.Unsigned_64 := 0;
               Sys_Rc, Rc_Good, Rc_SymD, Rc_SymF, Rc_Fifo : Interfaces.C.int;
               use type Interfaces.C.int;
            begin
               Sys_Rc := C_System (Setup_Cmd);
               pragma Unreferenced (Sys_Rc);
               Rc_Good := C_Read_WWW_File
                 (Root_C, Good_Rel (1)'Address, 13, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_SymD := C_Read_WWW_File
                 (Root_C, Sym_Dir (1)'Address, 15, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_SymF := C_Read_WWW_File
                 (Root_C, Sym_File (1)'Address, 11, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Rc_Fifo := C_Read_WWW_File
                 (Root_C, Fifo_Rel (1)'Address, 9, 0, Out_Buf (1)'Address, 64,
                  Out_Read'Address, Out_Tot'Address);
               Sys_Rc := C_System (Clean_Cmd);
               Interfaces.C.Strings.Free (Setup_Cmd);
               Interfaces.C.Strings.Free (Clean_Cmd);
               Interfaces.C.Strings.Free (Root_C);
               Check ("quic_read_www_file serves regular nested file via openat traversal",
                      Rc_Good = 0 and then Str_Eq (Out_Buf, 7, "SAFE_OK"));
               Check ("quic_read_www_file blocks directory symlink & leaf symlink escapes (O_NOFOLLOW)",
                      Rc_SymD /= 0 and then Rc_SymF /= 0);
               Check ("quic_read_www_file rejects FIFO non-blockingly via O_NONBLOCK + !S_ISREG",
                      Rc_Fifo /= 0);
            end;
         end if;

         --  12. RFC 9114 HTTP/3 Malformed Request-Header Semantic Rejection Suite
         declare
            --  a) Missing :method (:scheme https, :authority localhost, :path /)
            Q_No_Method : constant Byte_Array :=
              [16#00#, 16#00#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#];
            --  b) Missing :scheme (:method GET, :authority localhost, :path /)
            Q_No_Scheme : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#];
            --  c) Missing :path (:method GET, :scheme https, :authority localhost)
            Q_No_Path   : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t')];
            --  d) Duplicate :method (:method GET, :method POST, :scheme https, :authority localhost, :path /)
            Q_Dup_Meth  : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D4#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#];
            --  e) Uppercase header name (X-Test: 1) -> literal name 0x20 | 6 = 0x26
            Q_Upper_Hdr : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#,
               16#26#, Character'Pos ('X'), Character'Pos ('-'),
               Character'Pos ('T'), Character'Pos ('e'), Character'Pos ('s'),
               Character'Pos ('t'), 16#01#, Character'Pos ('1')];
            --  f) Pseudo-header after regular header (x-ok: 1, then :path /)
            Q_Pseudo_After : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#24#, Character'Pos ('x'), Character'Pos ('-'),
               Character'Pos ('o'), Character'Pos ('k'), 16#01#, Character'Pos ('1'),
               16#C1#];
            --  g) Response :status 200 (0xD9) in HTTP/3 request
            Q_Status_Req : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#, 16#D9#];
            --  h) Forbidden HTTP/1.1 connection: keep-alive header
            Q_Conn_Hdr   : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#,
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#,
               16#27#, 16#03#,
               Character'Pos ('c'), Character'Pos ('o'), Character'Pos ('n'),
               Character'Pos ('n'), Character'Pos ('e'), Character'Pos ('c'),
               Character'Pos ('t'), Character'Pos ('i'), Character'Pos ('o'),
               Character'Pos ('n'),
               16#0A#,
               Character'Pos ('k'), Character'Pos ('e'), Character'Pos ('e'),
               Character'Pos ('p'), Character'Pos ('-'), Character'Pos ('a'),
               Character'Pos ('l'), Character'Pos ('i'), Character'Pos ('v'),
               Character'Pos ('e')];

            function Rejects_As_Message_Error (Q : Byte_Array) return Boolean is
               Frm    : Byte_Array (1 .. 128);
               FW     : Natural;
               St_F   : Status_Code;
               Inf    : H3_Request_Start_Info;
               Fast_I : H3_Fast_Request_Info;
               Fast_B : Datagram_Buffer := [others => 0];
               Prio   : H3_Priority;
               Resp   : Byte_Array (1 .. 256);
               RLen   : Natural;
               Ok_H   : Boolean;
            begin
               Encode_H3_Frame (H3_Frame_Headers, Q, Frm, FW, St_F);
               if St_F /= Ok then
                  return False;
               end if;
               Inspect_H3_Request_Start (Frm (1 .. FW), Inf);
               Inspect_H3_Request_Fast (Frm (1 .. FW), Fast_I, Fast_B);
               Handle_H3_Request (Frm (1 .. FW), Prio, Resp, RLen, Ok_H);
               return Inf.Proto_Error = H3_Message_Error
                 and then not Inf.Valid
                 and then Fast_I.Proto_Error = H3_Message_Error
                 and then not Fast_I.Valid
                 and then not Ok_H;
            end Rejects_As_Message_Error;
         begin
            Check ("RFC 9114 §4.3.1: missing :method rejected with H3_MESSAGE_ERROR (0x010E)",
                   Rejects_As_Message_Error (Q_No_Method));
            Check ("RFC 9114 §4.3.1: missing :scheme rejected with H3_MESSAGE_ERROR (0x010E)",
                   Rejects_As_Message_Error (Q_No_Scheme));
            Check ("RFC 9114 §4.3.1: missing :path rejected with H3_MESSAGE_ERROR (0x010E)",
                   Rejects_As_Message_Error (Q_No_Path));
            Check ("RFC 9114 §4.3: duplicate :method rejected with H3_MESSAGE_ERROR (0x010E)",
                   Rejects_As_Message_Error (Q_Dup_Meth));
            Check ("RFC 9114 §4.2: uppercase header name 'X-Test' rejected with H3_MESSAGE_ERROR",
                   Rejects_As_Message_Error (Q_Upper_Hdr));
            Check ("RFC 9114 §4.3: pseudo-header after regular header rejected with H3_MESSAGE_ERROR",
                   Rejects_As_Message_Error (Q_Pseudo_After));
            Check ("RFC 9114 §4.3.1: :status pseudo-header in request rejected with H3_MESSAGE_ERROR",
                   Rejects_As_Message_Error (Q_Status_Req));
            Check ("RFC 9114 §4.2: forbidden 'connection: keep-alive' rejected with H3_MESSAGE_ERROR",
                   Rejects_As_Message_Error (Q_Conn_Hdr));
         end;

         --  13. RFC 9114 §4.1.2 / RFC 9110 §8.6 Strict Content-Length & Stream-Completion Agreement Suite
         declare
            --  POST https://localhost/echo with content-length: abc (static name ref 4 -> 0x54)
            Q_CL_ABC : constant Byte_Array :=
              [16#00#, 16#00#, 16#D4#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#05#, Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('c'), Character'Pos ('h'), Character'Pos ('o'),
               16#54#, 16#03#, Character'Pos ('a'), Character'Pos ('b'), Character'Pos ('c')];
            --  POST https://localhost/echo with conflicting content-length: 5 and content-length: 9
            Q_CL_Conflict : constant Byte_Array :=
              [16#00#, 16#00#, 16#D4#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#05#, Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('c'), Character'Pos ('h'), Character'Pos ('o'),
               16#54#, 16#01#, Character'Pos ('5'),
               16#54#, 16#01#, Character'Pos ('9')];
            --  POST https://localhost/echo with content-length: 9
            Q_CL_9 : constant Byte_Array :=
              [16#00#, 16#00#, 16#D4#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#05#, Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('c'), Character'Pos ('h'), Character'Pos ('o'),
               16#54#, 16#01#, Character'Pos ('9')];
            --  POST https://localhost/echo with content-length: 1
            Q_CL_1 : constant Byte_Array :=
              [16#00#, 16#00#, 16#D4#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#05#, Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('c'), Character'Pos ('h'), Character'Pos ('o'),
               16#54#, 16#01#, Character'Pos ('1')];
            --  HTTP/3 trailer block containing content-length: 9 (disallowed in trailers!)
            Q_CL_Trailer : constant Byte_Array :=
              [16#00#, 16#00#, 16#54#, 16#01#, Character'Pos ('9')];

            Body_1 : constant Byte_Array (1 .. 1) := [1 => Character'Pos ('X')];
            Body_9 : constant Byte_Array (1 .. 9) :=
              [Character'Pos ('1'), Character'Pos ('2'), Character'Pos ('3'),
               Character'Pos ('4'), Character'Pos ('5'), Character'Pos ('6'),
               Character'Pos ('7'), Character'Pos ('8'), Character'Pos ('9')];

            Stream_Buf : Byte_Array (1 .. 256) := [others => 0];
            Tmp_Frm    : Byte_Array (1 .. 64)  := [others => 0];
            Chunk_1    : Byte_Array (1 .. 32)  := [others => 0];
            HW, DW, TW : Natural;
            St_E       : Status_Code;
            Fast_I     : H3_Fast_Request_Info;
            Fast_B     : Datagram_Buffer := [others => 0];
            Start_I    : H3_Request_Start_Info;
            Prio_H     : H3_Priority;
            Resp_B     : Byte_Array (1 .. 256);
            Resp_L     : Natural;
            Ok_H       : Boolean;
            Rem_B    : U64 := 0;
            Saw_Tr   : Boolean := False;
            Tot_D    : U64 := 0;
            Decl_Add : U64 := 0;
            Cons_C   : Natural;
            Body_Out : Datagram_Buffer := [others => 0];
            Body_Len : Natural;
            Err_C    : U64;
         begin
            --  13a. content-length: abc -> H3_MESSAGE_ERROR
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_ABC, Stream_Buf, HW, St_E);
            Inspect_H3_Request_Start (Stream_Buf (1 .. HW), Start_I);
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW), Prio_H, Resp_B, Resp_L, Ok_H);
            Check ("HTTP/3 'content-length: abc' rejected with H3_MESSAGE_ERROR (0x010E)",
                   not Start_I.Valid and then Start_I.Proto_Error = H3_Message_Error
                   and then not Fast_I.Valid and then Fast_I.Proto_Error = H3_Message_Error
                   and then not Ok_H);

            --  13b. Conflicting duplicate content-length: 5 and 9 -> H3_MESSAGE_ERROR
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_Conflict, Stream_Buf, HW, St_E);
            Inspect_H3_Request_Start (Stream_Buf (1 .. HW), Start_I);
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW), Prio_H, Resp_B, Resp_L, Ok_H);
            Check ("HTTP/3 conflicting 'content-length: 5, 9' rejected with H3_MESSAGE_ERROR (0x010E)",
                   not Start_I.Valid and then Start_I.Proto_Error = H3_Message_Error
                   and then not Fast_I.Valid and then Fast_I.Proto_Error = H3_Message_Error
                   and then not Ok_H);

            --  13c. 1-byte DATA body declaring content-length: 9 -> H3_MESSAGE_ERROR at stream completion
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_9, Stream_Buf, HW, St_E);
            Encode_H3_Frame (H3_Frame_Data, Body_1, Tmp_Frm, DW, St_E);
            Stream_Buf (HW + 1 .. HW + DW) := Tmp_Frm (1 .. DW);
            Chunk_1 (1 .. DW) := Tmp_Frm (1 .. DW);
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW + DW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW + DW), Prio_H, Resp_B, Resp_L, Ok_H);
            Inspect_H3_Request_Start (Stream_Buf (1 .. HW), Start_I);
            Rem_B  := Start_I.Rem_Data_Bytes;
            Saw_Tr := Start_I.Saw_Trailers;
            Tot_D  := Start_I.Total_Data_Bytes;
            Parse_H3_Body_Chunk_Incremental
              (Chunk_1 (1 .. DW), Rem_B, Body_Out, Body_Len,
               Cons_C, Err_C, Saw_Tr, Decl_Add);
            Tot_D := Tot_D + Decl_Add;
            Check ("HTTP/3 1-byte body declaring 'content-length: 9' rejected (single & incremental)",
                   not Ok_H
                   and then Fast_I.Valid
                   and then Fast_I.Has_Content_Length
                   and then Fast_I.Content_Length = 9
                   and then Fast_I.Total_Data_Bytes = 1
                   and then Err_C = 0
                   and then Rem_B = 0
                   and then Cons_C = DW
                   and then Tot_D = 1
                   and then Tot_D /= Start_I.Content_Length);

            --  13d. 9-byte DATA body declaring content-length: 1 -> H3_MESSAGE_ERROR immediately
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_1, Stream_Buf, HW, St_E);
            Encode_H3_Frame (H3_Frame_Data, Body_9, Tmp_Frm, DW, St_E);
            Stream_Buf (HW + 1 .. HW + DW) := Tmp_Frm (1 .. DW);
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW + DW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW + DW), Prio_H, Resp_B, Resp_L, Ok_H);
            Check ("HTTP/3 9-byte body declaring 'content-length: 1' rejected with H3_MESSAGE_ERROR",
                   not Fast_I.Valid and then Fast_I.Proto_Error = H3_Message_Error and then not Ok_H);

            --  13e. content-length in HTTP/3 trailers -> H3_MESSAGE_ERROR
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_9, Stream_Buf, HW, St_E);
            Encode_H3_Frame (H3_Frame_Data, Body_9, Tmp_Frm, DW, St_E);
            Stream_Buf (HW + 1 .. HW + DW) := Tmp_Frm (1 .. DW);
            Encode_H3_Frame (H3_Frame_Headers, Q_CL_Trailer, Tmp_Frm, TW, St_E);
            Stream_Buf (HW + DW + 1 .. HW + DW + TW) := Tmp_Frm (1 .. TW);
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW + DW + TW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW + DW + TW), Prio_H, Resp_B, Resp_L, Ok_H);
            Check ("HTTP/3 trailer carrying 'content-length' rejected with H3_MESSAGE_ERROR",
                   not Fast_I.Valid and then Fast_I.Proto_Error = H3_Message_Error and then not Ok_H);

            --  13f. Valid exact 9-byte DATA body declaring content-length: 9 -> 200 OK
            Inspect_H3_Request_Fast (Stream_Buf (1 .. HW + DW), Fast_I, Fast_B);
            Handle_H3_Request (Stream_Buf (1 .. HW + DW), Prio_H, Resp_B, Resp_L, Ok_H);
            Check ("HTTP/3 valid 'content-length: 9' with 9-byte DATA body accepted (200 OK)",
                   Fast_I.Valid
                   and then Fast_I.Has_Content_Length
                   and then Fast_I.Content_Length = 9
                   and then Fast_I.Total_Data_Bytes = 9
                   and then Ok_H and then Resp_L > 9);
         end;

         --  14. RFC 9114 §4.3.1 / RFC 9110 §7.2 Authority & Host Validation Suite
         declare
            --  14a. Neither :authority nor host
            Q_Neither_Auth_Host : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#];
            --  14b. Empty :authority via QPACK static index 0 (0xC0)
            Q_Empty_Auth_Idx : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C0#, 16#C1#];
            --  14c. Empty :authority via literal name ref 0 (0x50, len 0)
            Q_Empty_Auth_Lit : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#50#, 16#00#, 16#C1#];
            --  14d. Empty host header without :authority
            Q_Empty_Host : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'), 16#00#];
            --  14e. Conflicting :authority (localhost) and host (other.example)
            Q_Conflict_Host : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#0D#, Character'Pos ('o'), Character'Pos ('t'),
               Character'Pos ('h'), Character'Pos ('e'), Character'Pos ('r'),
               Character'Pos ('.'), Character'Pos ('e'), Character'Pos ('x'),
               Character'Pos ('a'), Character'Pos ('m'), Character'Pos ('p'),
               Character'Pos ('l'), Character'Pos ('e')];
            --  14f. Conflicting ports (:authority localhost:4433 vs host localhost:4434)
            Q_Conflict_Port : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0E#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('4'),
               Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('3'),
               16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#0E#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('4'),
               Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('4')];
            --  14g. Duplicate host headers
            Q_Dup_Host : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t')];
            --  14h. Prohibited userinfo u@localhost in :authority
            Q_Userinfo_Auth : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0B#, Character'Pos ('u'), Character'Pos ('@'),
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t'),
               16#C1#];
            --  14i. Prohibited userinfo u@localhost in host (without :authority)
            Q_Userinfo_Host : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#0B#, Character'Pos ('u'), Character'Pos ('@'),
               Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t')];
            --  14j. Malformed authority syntax: port > 65535, slash in authority, unbracketed IPv6
            Q_Bad_Port : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0F#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('9'),
               Character'Pos ('9'), Character'Pos ('9'), Character'Pos ('9'),
               Character'Pos ('9'), 16#C1#];
            Q_Path_In_Auth : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0E#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('v'), Character'Pos ('i'), Character'Pos ('l'),
               16#C1#];
            Q_Unbracketed_V6 : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#03#, Character'Pos (':'), Character'Pos (':'),
               Character'Pos ('1'), 16#C1#];
            --  14k. Forbidden host header in HTTP/3 trailers
            Q_Valid_Post : constant Byte_Array :=
              [16#00#, 16#00#, 16#D4#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#05#, Character'Pos ('/'), Character'Pos ('e'),
               Character'Pos ('c'), Character'Pos ('h'), Character'Pos ('o')];
            Q_Host_Trailer : constant Byte_Array :=
              [16#00#, 16#00#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t')];
            --  14l. Positive: Host-only request, matching case-insensitive :authority + host, bracketed IPv6
            Q_Host_Only_OK : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#0E#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('4'),
               Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('3')];
            Q_Match_Case_OK : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0E#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('4'),
               Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('3'),
               16#C1#,
               16#24#, Character'Pos ('h'), Character'Pos ('o'),
               Character'Pos ('s'), Character'Pos ('t'),
               16#0E#, Character'Pos ('L'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('H'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'), Character'Pos (':'), Character'Pos ('4'),
               Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('3')];
            Q_IPv6_Bracket_OK : constant Byte_Array :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#0A#, Character'Pos ('['), Character'Pos (':'),
               Character'Pos (':'), Character'Pos ('1'), Character'Pos (']'),
               Character'Pos (':'), Character'Pos ('4'), Character'Pos ('4'),
               Character'Pos ('3'), Character'Pos ('3'),
               16#C1#];

            function Rejects_Auth (Q : Byte_Array) return Boolean is
               Frm    : Byte_Array (1 .. 192);
               FW     : Natural;
               St_F   : Status_Code;
               Inf    : H3_Request_Start_Info;
               Fast_I : H3_Fast_Request_Info;
               Fast_B : Datagram_Buffer := [others => 0];
               Prio   : H3_Priority;
               Resp   : Byte_Array (1 .. 256);
               RLen   : Natural;
               Ok_H   : Boolean;
            begin
               Encode_H3_Frame (H3_Frame_Headers, Q, Frm, FW, St_F);
               if St_F /= Ok then
                  return False;
               end if;
               Inspect_H3_Request_Start (Frm (1 .. FW), Inf);
               Inspect_H3_Request_Fast (Frm (1 .. FW), Fast_I, Fast_B);
               Handle_H3_Request (Frm (1 .. FW), Prio, Resp, RLen, Ok_H);
               return Inf.Proto_Error = H3_Message_Error
                 and then not Inf.Valid
                 and then Fast_I.Proto_Error = H3_Message_Error
                 and then not Fast_I.Valid
                 and then not Ok_H;
            end Rejects_Auth;

            function Accepts_Auth (Q : Byte_Array) return Boolean is
               Frm    : Byte_Array (1 .. 192);
               FW     : Natural;
               St_F   : Status_Code;
               Inf    : H3_Request_Start_Info;
               Fast_I : H3_Fast_Request_Info;
               Fast_B : Datagram_Buffer := [others => 0];
               Prio   : H3_Priority;
               Resp   : Byte_Array (1 .. 256);
               RLen   : Natural;
               Ok_H   : Boolean;
            begin
               Encode_H3_Frame (H3_Frame_Headers, Q, Frm, FW, St_F);
               if St_F /= Ok then
                  return False;
               end if;
               Inspect_H3_Request_Start (Frm (1 .. FW), Inf);
               Inspect_H3_Request_Fast (Frm (1 .. FW), Fast_I, Fast_B);
               Handle_H3_Request (Frm (1 .. FW), Prio, Resp, RLen, Ok_H);
               return Inf.Valid
                 and then Inf.Proto_Error = 0
                 and then Fast_I.Valid
                 and then Fast_I.Proto_Error = 0
                 and then Ok_H
                 and then RLen > 10;
            end Accepts_Auth;

            function Make_Auth_QPACK (S : String) return Byte_Array is
               Out_B : Byte_Array (1 .. 7 + S'Length);
            begin
               Out_B (1 .. 6) := [16#00#, 16#00#, 16#D1#, 16#D7#, 16#50#, Byte (S'Length)];
               for I in 1 .. S'Length loop
                  Out_B (6 + I) := Byte (Character'Pos (S (S'First + I - 1)));
               end loop;
               Out_B (7 + S'Length) := 16#C1#;
               return Out_B;
            end Make_Auth_QPACK;

            function Make_Host_QPACK (S : String) return Byte_Array is
               Out_B : Byte_Array (1 .. 11 + S'Length);
            begin
               Out_B (1 .. 11) :=
                 [16#00#, 16#00#, 16#D1#, 16#D7#, 16#C1#,
                  16#24#, Character'Pos ('h'), Character'Pos ('o'),
                  Character'Pos ('s'), Character'Pos ('t'), Byte (S'Length)];
               for I in 1 .. S'Length loop
                  Out_B (11 + I) := Byte (Character'Pos (S (S'First + I - 1)));
               end loop;
               return Out_B;
            end Make_Host_QPACK;

            Tr_Stream : Byte_Array (1 .. 256) := [others => 0];
            Tr_Tmp    : Byte_Array (1 .. 64)  := [others => 0];
            HW, DW, TW : Natural;
            St_T       : Status_Code;
            Fast_Tr    : H3_Fast_Request_Info;
            Fast_TB    : Datagram_Buffer := [others => 0];
            Prio_T     : H3_Priority;
            Resp_T     : Byte_Array (1 .. 256);
            RLen_T     : Natural;
            Ok_T       : Boolean;
         begin
            Check ("RFC 9114 §4.3.1: request with neither :authority nor Host rejected (0x010E)",
                   Rejects_Auth (Q_Neither_Auth_Host));
            Check ("RFC 9114 §4.3.1: empty :authority via static index 0 (0xC0) rejected (0x010E)",
                   Rejects_Auth (Q_Empty_Auth_Idx));
            Check ("RFC 9114 §4.3.1: empty :authority literal (0x50 0x00) rejected (0x010E)",
                   Rejects_Auth (Q_Empty_Auth_Lit));
            Check ("RFC 9114 §4.3.1: empty Host header without :authority rejected (0x010E)",
                   Rejects_Auth (Q_Empty_Host));
            Check ("RFC 9114 §4.3.1: conflicting :authority and Host values rejected (0x010E)",
                   Rejects_Auth (Q_Conflict_Host));
            Check ("RFC 9114 §4.3.1: conflicting :authority and Host ports rejected (0x010E)",
                   Rejects_Auth (Q_Conflict_Port));
            Check ("RFC 9110 §5.4: duplicate Host headers rejected with H3_MESSAGE_ERROR",
                   Rejects_Auth (Q_Dup_Host));
            Check ("RFC 9110 §4.2.4: prohibited userinfo 'u@localhost' in :authority rejected",
                   Rejects_Auth (Q_Userinfo_Auth));
            Check ("RFC 9110 §7.2: prohibited userinfo 'u@localhost' in Host rejected",
                   Rejects_Auth (Q_Userinfo_Host));
            Check ("RFC 3986 §3.2: malformed authority port/slash/unbracketed-IPv6 rejected",
                   Rejects_Auth (Q_Bad_Port)
                   and then Rejects_Auth (Q_Path_In_Auth)
                   and then Rejects_Auth (Q_Unbracketed_V6));
            Check ("RFC 3986 §3.2.2: malformed IPv6 '[:]', '[::::]', '[1:2:3]', '[12345::1]' rejected",
                   Rejects_Auth (Make_Auth_QPACK ("[:]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[::::]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[12345::1]"))
                   and then Rejects_Auth (Make_Host_QPACK ("[:]"))
                   and then Rejects_Auth (Make_Host_QPACK ("[::::]"))
                   and then Rejects_Auth (Make_Host_QPACK ("[1:2:3]"))
                   and then Rejects_Auth (Make_Host_QPACK ("[12345::1]")));
            Check ("RFC 3986 §3.2.2: malformed IPv6 compression, colons & group counts rejected",
                   Rejects_Auth (Make_Auth_QPACK ("[:::]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1::2::3]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[:1::2]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1::2:]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3:4:5:6:7]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3:4:5:6:7:8:9]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3:4:5:6:7::8]")));
            Check ("RFC 3986 §3.2.2: malformed embedded IPv4 in IPv6 authority rejected",
                   Rejects_Auth (Make_Auth_QPACK ("[::ffff:256.0.0.1]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[::ffff:1.2.3]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[::ffff:01.0.0.1]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[::ffff:127.0.0.1:80]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3:4:5:6::127.0.0.1]"))
                   and then Rejects_Auth (Make_Auth_QPACK ("[1:2:3:4:5:127.0.0.1]")));

            Encode_H3_Frame (H3_Frame_Headers, Q_Valid_Post, Tr_Stream, HW, St_T);
            Encode_H3_Frame (H3_Frame_Data, [1 => Character'Pos ('A')], Tr_Tmp, DW, St_T);
            Tr_Stream (HW + 1 .. HW + DW) := Tr_Tmp (1 .. DW);
            Encode_H3_Frame (H3_Frame_Headers, Q_Host_Trailer, Tr_Tmp, TW, St_T);
            Tr_Stream (HW + DW + 1 .. HW + DW + TW) := Tr_Tmp (1 .. TW);
            Inspect_H3_Request_Fast (Tr_Stream (1 .. HW + DW + TW), Fast_Tr, Fast_TB);
            Handle_H3_Request (Tr_Stream (1 .. HW + DW + TW), Prio_T, Resp_T, RLen_T, Ok_T);
            Check ("RFC 9110 §6.5.1: Host header in HTTP/3 trailers rejected with H3_MESSAGE_ERROR",
                   not Fast_Tr.Valid and then Fast_Tr.Proto_Error = H3_Message_Error and then not Ok_T);

            Check ("RFC 9114 §4.3.1: valid Host-only, case-insensitive match, and RFC 3986 IPv6 accepted",
                   Accepts_Auth (Q_Host_Only_OK)
                   and then Accepts_Auth (Q_Match_Case_OK)
                   and then Accepts_Auth (Q_IPv6_Bracket_OK)
                   and then Accepts_Auth (Make_Auth_QPACK ("[::]:4433"))
                   and then Accepts_Auth (Make_Auth_QPACK ("[fe80::]"))
                   and then Accepts_Auth (Make_Auth_QPACK ("[2001:db8:85a3:0:0:8a2e:370:7334]:4433"))
                   and then Accepts_Auth (Make_Auth_QPACK ("[::ffff:192.0.2.128]:4433"))
                   and then Accepts_Auth (Make_Auth_QPACK ("[0:0:0:0:0:ffff:127.0.0.1]")));
         end;

         --  15. QPACK Exact Value Preservation, 513-1,000B Cookies & 16 KiB Field-Section Alignment
         declare
            procedure Append_Cookie_Field
              (Buf    : in out Byte_Array;
               Pos    : in out Positive;
               Val_L  : Natural;
               Seed   : Natural)
            is
               W_Int : Natural;
               St_I  : Status_Code;
            begin
               --  0x55 = Literal with static name reference 5 ("cookie")
               Buf (Pos) := 16#55#;
               Pos := Pos + 1;
               Encode_Prefixed_Int (U64 (Val_L), 7, 16#00#, Buf, Pos, W_Int, St_I);
               Pos := Pos + W_Int;
               for K in 1 .. Val_L loop
                  Buf (Pos + K - 1) :=
                    Byte (Character'Pos ('a') + ((K + Seed) mod 26));
               end loop;
               Pos := Pos + Val_L;
            end Append_Cookie_Field;

            Q_Buf      : Byte_Array (1 .. 18_400) := [others => 0];
            Frm_Buf    : Byte_Array (1 .. 18_432) := [others => 0];
            Pos        : Positive;
            FW         : Natural;
            St_Q       : Status_Code;
            Dec_Full   : Decoded_Headers;
            Sum_Res    : Request_Header_Summary;
            Fast_Info  : H3_Fast_Request_Info;
            Start_Info : H3_Request_Start_Info;
            Scratch_B  : Datagram_Buffer := [others => 0];
            Prio_R     : H3_Priority;
            Resp_R     : Byte_Array (1 .. 512) := [others => 0];
            Resp_RLen  : Natural;
            Ok_R       : Boolean;
            Hdr_431    : H3_Frame_Header;
            HC_431     : Natural;
            Dec_431    : Decoded_Headers;
            Exact_300  : Boolean := True;
            Exact_1000 : Boolean := True;
         begin
            --  15a. Direct Decode_Field_Section preserves 300-byte and 1,000-byte values verbatim
            Q_Buf (1 .. 18) :=
              [16#00#, 16#00#, 16#D1#, 16#D7#,
               16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
               Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
               Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
               Character'Pos ('t'),
               16#51#, 16#01#, Character'Pos ('/')];
            Pos := 19;
            Append_Cookie_Field (Q_Buf, Pos, 300, 3);
            Append_Cookie_Field (Q_Buf, Pos, 1_000, 7);
            Decode_Field_Section (Q_Buf (1 .. Pos - 1), Dec_Full, St_Q);
            if St_Q = Ok and then Dec_Full.Count = 6 then
               for K in 1 .. 300 loop
                  if Dec_Full.Fields (5).Value (K)
                    /= Byte (Character'Pos ('a') + ((K + 3) mod 26))
                  then
                     Exact_300 := False;
                  end if;
               end loop;
               for K in 1 .. 1_000 loop
                  if Dec_Full.Fields (6).Value (K)
                    /= Byte (Character'Pos ('a') + ((K + 7) mod 26))
                  then
                     Exact_1000 := False;
                  end if;
               end loop;
            else
               Exact_300  := False;
               Exact_1000 := False;
            end if;
            Check ("QPACK Decode_Field_Section preserves 300B and 1,000B header values verbatim",
                   St_Q = Ok
                   and then Dec_Full.Count = 6
                   and then Dec_Full.Fields (5).Value_Len = 300
                   and then Dec_Full.Fields (6).Value_Len = 1_000
                   and then Exact_300
                   and then Exact_1000);

            --  15b. Direct Decode_Field_Section rejects >Max_Header_Val_Len (5,000B) with Buffer_Too_Small
            Pos := 19;
            Append_Cookie_Field (Q_Buf, Pos, 5_000, 1);
            Decode_Field_Section (Q_Buf (1 .. Pos - 1), Dec_Full, St_Q);
            Check ("QPACK Decode_Field_Section rejects valid 5,000B value with Buffer_Too_Small (no truncation)",
                   St_Q = Buffer_Too_Small and then Dec_Full.Count = 0);

            --  Corrupt trailing QPACK instruction after 5,000B value must still return Invalid_Header!
            Q_Buf (Pos) := 16#80#; --  dynamic table reference with T=0 (invalid when RIC=0)
            Decode_Field_Section (Q_Buf (1 .. Pos), Dec_Full, St_Q);
            Check ("QPACK Decode_Field_Section still classifies malformed QPACK after oversized value as Invalid_Header",
                   St_Q = Invalid_Header);

            --  15c. HTTP/3 accepts 513B and 1,000B session-cookie values without QPACK_DECOMPRESSION_FAILED
            Pos := 19;
            Append_Cookie_Field (Q_Buf, Pos, 513, 5);
            Append_Cookie_Field (Q_Buf, Pos, 1_000, 11);
            Encode_H3_Frame (H3_Frame_Headers, Q_Buf (1 .. Pos - 1), Frm_Buf, FW, St_Q);
            Inspect_H3_Request_Fast (Frm_Buf (1 .. FW), Fast_Info, Scratch_B);
            Inspect_H3_Request_Start (Frm_Buf (1 .. FW), Start_Info);
            Handle_H3_Request (Frm_Buf (1 .. FW), Prio_R, Resp_R, Resp_RLen, Ok_R);
            Check ("HTTP/3 accepts 513B + 1,000B session cookies (200 OK, zero QPACK_DECOMPRESSION_FAILED)",
                   St_Q = Ok
                   and then Fast_Info.Valid
                   and then not Fast_Info.Header_Too_Large
                   and then Fast_Info.Proto_Error = 0
                   and then Start_Info.Valid
                   and then Ok_R
                   and then Resp_RLen > 10);

            --  15d. Four 450-byte cookies (~1,980B) AND twelve 1,000-byte cookies (~12.6 KiB <= 16 KiB) succeed
            Pos := 19;
            for C_Idx in 1 .. 4 loop
               Append_Cookie_Field (Q_Buf, Pos, 450, C_Idx);
            end loop;
            Encode_H3_Frame (H3_Frame_Headers, Q_Buf (1 .. Pos - 1), Frm_Buf, FW, St_Q);
            Inspect_H3_Request_Fast (Frm_Buf (1 .. FW), Fast_Info, Scratch_B);
            Check ("HTTP/3 accepts four 450-byte cookie fields (~1,980B <= 16 KiB advertised limit)",
                   St_Q = Ok
                   and then Fast_Info.Valid
                   and then not Fast_Info.Header_Too_Large
                   and then Fast_Info.Proto_Error = 0);

            Pos := 19;
            for C_Idx in 1 .. 12 loop
               Append_Cookie_Field (Q_Buf, Pos, 1_000, C_Idx);
            end loop;
            Encode_H3_Frame (H3_Frame_Headers, Q_Buf (1 .. Pos - 1), Frm_Buf, FW, St_Q);
            Inspect_H3_Request_Fast (Frm_Buf (1 .. FW), Fast_Info, Scratch_B);
            Check ("HTTP/3 accepts twelve 1,000-byte cookie fields (~12.6 KiB <= 16 KiB advertised limit)",
                   St_Q = Ok
                   and then Fast_Info.Valid
                   and then not Fast_Info.Header_Too_Large
                   and then Fast_Info.Proto_Error = 0);

            --  15e. Valid QPACK exceeding 16 KiB SETTINGS_MAX_FIELD_SECTION_SIZE responds 431 (never 0x0200)
            Pos := 19;
            for C_Idx in 1 .. 16 loop
               Append_Cookie_Field (Q_Buf, Pos, 1_000, C_Idx);
            end loop;
            Decode_Request_Field_Section (Q_Buf (1 .. Pos - 1), Sum_Res, St_Q);
            Encode_H3_Frame (H3_Frame_Headers, Q_Buf (1 .. Pos - 1), Frm_Buf, FW, St_Q);
            Inspect_H3_Request_Fast (Frm_Buf (1 .. FW), Fast_Info, Scratch_B);
            Handle_H3_Request (Frm_Buf (1 .. FW), Prio_R, Resp_R, Resp_RLen, Ok_R);
            Decode_Frame_Header (Resp_R, 1, Resp_RLen, Hdr_431, HC_431, St_Q);
            Decode_Field_Section
              (Resp_R (1 + HC_431 .. HC_431 + Natural (Hdr_431.Payload_Len)),
               Dec_431, St_Q);
            Check ("HTTP/3 >16 KiB valid QPACK field section rejected with 431 (not QPACK_DECOMPRESSION_FAILED)",
                   not Sum_Res.Semantic_Error
                   and then Fast_Info.Valid
                   and then Fast_Info.Header_Too_Large
                   and then Fast_Info.Proto_Error = 0
                   and then Ok_R
                   and then St_Q = Ok
                   and then Dec_431.Has_Status
                   and then Dec_431.Status_Code = 431);
         end;

         --  16. RFC 9110 §4.1 / §15.5.15: :path is preserved byte-exactly up to Max_H3_Path_Len
         --      (no 256-byte truncation) and longer well-formed targets are rejected with 414.
         declare
            function Path_Byte (K : Positive) return Byte is
              (if K = 1 then Character'Pos ('/')
               else Byte (Character'Pos ('a') + (K * 7) mod 26));

            procedure Build_Path_Req
              (Path_L   : Positive;
               Lit_Name : Boolean;
               Q        : out Byte_Array;
               Q_Len    : out Natural)
            is
               Pos   : Positive := 16;
               W_Int : Natural;
               St_I  : Status_Code;
            begin
               Q := [others => 0];
               Q (1 .. 15) :=
                 [16#00#, 16#00#, 16#D1#, 16#D7#,
                  16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'),
                  Character'Pos ('c'), Character'Pos ('a'), Character'Pos ('l'),
                  Character'Pos ('h'), Character'Pos ('o'), Character'Pos ('s'),
                  Character'Pos ('t')];
               if Lit_Name then
                  --  Literal field line with literal name ":path" (001 N H=0 len=5)
                  Q (Pos .. Pos + 5) :=
                    [16#25#, Character'Pos (':'), Character'Pos ('p'),
                     Character'Pos ('a'), Character'Pos ('t'), Character'Pos ('h')];
                  Pos := Pos + 6;
               else
                  Q (Pos) := 16#51#;  --  literal with static name ref 1 (:path)
                  Pos := Pos + 1;
               end if;
               Encode_Prefixed_Int (U64 (Path_L), 7, 16#00#, Q, Pos, W_Int, St_I);
               Pos := Pos + W_Int;
               for K in 1 .. Path_L loop
                  Q (Pos + K - 1) := Path_Byte (K);
               end loop;
               Q_Len := Pos + Path_L - 1;
            end Build_Path_Req;

            Q_P      : Byte_Array (1 .. 18_000);
            Q_PL     : Natural;
            F_P      : Byte_Array (1 .. 18_432);
            F_PW     : Natural;
            St_P     : Status_Code;
            Fast_P   : H3_Fast_Request_Info;
            Start_P  : H3_Request_Start_Info;
            Scr_P    : Datagram_Buffer := [others => 0];
            Prio_P   : H3_Priority;
            Resp_P   : Byte_Array (1 .. 1500);
            RLen_P   : Natural;
            Ok_P     : Boolean;
            Sum_P    : Request_Header_Summary;
            PTL_P    : Boolean;

            function Exact_Path (Info_Path : Byte_Array; Info_Len : Natural; L : Positive)
              return Boolean
            is
            begin
               if Info_Len /= L then
                  return False;
               end if;
               for K in 1 .. L loop
                  if Info_Path (Info_Path'First + K - 1) /= Path_Byte (K) then
                     return False;
                  end if;
               end loop;
               return True;
            end Exact_Path;

            function Accepts_Exact (L : Positive; Lit : Boolean) return Boolean is
            begin
               Build_Path_Req (L, Lit, Q_P, Q_PL);
               Encode_H3_Frame (H3_Frame_Headers, Q_P (1 .. Q_PL), F_P, F_PW, St_P);
               if St_P /= Ok then
                  return False;
               end if;
               Inspect_H3_Request_Fast (F_P (1 .. F_PW), Fast_P, Scr_P);
               Inspect_H3_Request_Start (F_P (1 .. F_PW), Start_P);
               return Fast_P.Valid
                 and then Fast_P.Proto_Error = 0
                 and then not Fast_P.URI_Too_Long
                 and then not Fast_P.Header_Too_Large
                 and then Exact_Path (Fast_P.Path, Fast_P.Path_Len, L)
                 and then Start_P.Valid
                 and then not Start_P.URI_Too_Long
                 and then Exact_Path (Start_P.Path, Start_P.Path_Len, L);
            end Accepts_Exact;

            function Rejects_414 (L : Positive; Lit : Boolean) return Boolean is
               Hdr_R : H3_Frame_Header;
               HC_R  : Natural;
               Dec_R : Decoded_Headers;
            begin
               Build_Path_Req (L, Lit, Q_P, Q_PL);
               Decode_Request_Field_Section_Ex (Q_P (1 .. Q_PL), Sum_P, PTL_P, St_P);
               if St_P /= Buffer_Too_Small or else not PTL_P then
                  return False;
               end if;
               Encode_H3_Frame (H3_Frame_Headers, Q_P (1 .. Q_PL), F_P, F_PW, St_P);
               Inspect_H3_Request_Fast (F_P (1 .. F_PW), Fast_P, Scr_P);
               Inspect_H3_Request_Start (F_P (1 .. F_PW), Start_P);
               Handle_H3_Request (F_P (1 .. F_PW), Prio_P, Resp_P, RLen_P, Ok_P);
               if not Ok_P then
                  return False;
               end if;
               Decode_Frame_Header (Resp_P, 1, RLen_P, Hdr_R, HC_R, St_P);
               Decode_Field_Section
                 (Resp_P (1 + HC_R .. HC_R + Natural (Hdr_R.Payload_Len)), Dec_R, St_P);
               return Fast_P.Valid
                 and then Fast_P.URI_Too_Long
                 and then not Fast_P.Header_Too_Large
                 and then Fast_P.Proto_Error = 0
                 and then Fast_P.Path_Len = 0
                 and then Start_P.URI_Too_Long
                 and then St_P = Ok
                 and then Dec_R.Has_Status
                 and then Dec_R.Status_Code = 414;
            end Rejects_414;

            All_Exact : Boolean := True;
         begin
            for L of Positive_List'(1, 255, 256, 257, 1_000, 4_096, 8_191, 8_192) loop
               All_Exact := All_Exact and then Accepts_Exact (L, False)
                                      and then Accepts_Exact (L, True);
            end loop;
            Check ("HTTP/3 :path of 1/255/256/257/1,000/4,096/8,191/8,192 bytes preserved byte-exactly"
                   & " (static-name & literal-name QPACK)",
                   All_Exact);

            Check ("HTTP/3 well-formed 8,193B and 12,000B :path rejected with 414 (no truncation,"
                   & " no protocol error)",
                   Rejects_414 (8_193, False) and then Rejects_414 (8_193, True)
                   and then Rejects_414 (12_000, False) and then Rejects_414 (12_000, True));

            --  Malformed Huffman inside an over-long :path is still a QPACK error, not 414:
            --  an all-ones payload embeds the EOS symbol, which RFC 7541 §5.2 makes invalid.
            Build_Path_Req (8_193, False, Q_P, Q_PL);
            Q_P (17) := Q_P (17) or 16#80#;  --  H bit on the 7-bit string length prefix
            for K in Q_PL - 8_192 .. Q_PL loop
               Q_P (K) := 16#FF#;
            end loop;
            Decode_Request_Field_Section_Ex (Q_P (1 .. Q_PL), Sum_P, PTL_P, St_P);
            Check ("HTTP/3 malformed Huffman in over-long :path stays QPACK_DECOMPRESSION_FAILED",
                   St_P = Invalid_Header and then not PTL_P);

            --  Echo of a 257-byte path carries the complete path (previous defect: 256 bytes).
            Build_Path_Req (257, False, Q_P, Q_PL);
            Encode_H3_Frame (H3_Frame_Headers, Q_P (1 .. Q_PL), F_P, F_PW, St_P);
            Handle_H3_Request (F_P (1 .. F_PW), Prio_P, Resp_P, RLen_P, Ok_P);
            declare
               Hdr_E : H3_Frame_Header;
               HC_E  : Natural;
               Hdr_D : H3_Frame_Header;
               HC_D  : Natural;
               D_Off : Natural;
               Echo_Ok : Boolean := False;
            begin
               if Ok_P then
                  Decode_Frame_Header (Resp_P, 1, RLen_P, Hdr_E, HC_E, St_P);
                  D_Off := HC_E + Natural (Hdr_E.Payload_Len) + 1;
                  Decode_Frame_Header (Resp_P, D_Off, RLen_P, Hdr_D, HC_D, St_P);
                  Echo_Ok := St_P = Ok
                    and then Hdr_D.Frame_Type = H3_Frame_Data
                    and then Natural (Hdr_D.Payload_Len) = 6 + 257
                    and then Exact_Path (Resp_P (D_Off + HC_D + 6 .. RLen_P), 257, 257);
               end if;
               Check ("HTTP/3 echo of 257B :path returns all 257 bytes (no 256B truncation)",
                      Ok_P and then Echo_Ok);
            end;

            --  17. Multi-DATA POST exceeding 1,500B Max_Datagram_Size preserves tail without dropping bytes
            declare
               Post_Q    : constant Byte_Array (1 .. 19) :=
                 [16#00#, 16#00#, 16#D4#, 16#D7#,
                  16#50#, 16#09#, Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
                  Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'), Character'Pos ('o'),
                  Character'Pos ('s'), Character'Pos ('t'),
                  16#51#, 16#02#, Character'Pos ('/'), Character'Pos ('p')];
               D1        : Byte_Array (1 .. 800);
               D2        : Byte_Array (1 .. 750);
               Stream_B  : Byte_Array (1 .. 1_700) := [others => 0];
               Tmp_B     : Byte_Array (1 .. 1_700) := [others => 0];
               S_Pos     : Natural := 0;
               TW        : Natural := 0;
               Info_M    : H3_Fast_Request_Info;
               Init_B    : Datagram_Buffer := [others => 0];
               Cont_B    : Datagram_Buffer := [others => 0];
               Cont_Len  : Natural := 0;
               Cont_Cons : Natural := 0;
               Cont_Err  : U64 := 0;
               Cont_Tr   : Boolean := False;
               Cont_Add  : U64 := 0;
               Rem_B     : U64 := 0;
               Match_M   : Boolean := True;
            begin
               for I in D1'Range loop
                  D1 (I) := Byte (I mod 251);
               end loop;
               for I in D2'Range loop
                  D2 (I) := Byte ((I * 3) mod 251);
               end loop;
               Encode_H3_Frame (H3_Frame_Headers, Post_Q, Tmp_B, TW, St_P);
               Stream_B (1 .. TW) := Tmp_B (1 .. TW);
               S_Pos := TW;
               Encode_H3_Frame (H3_Frame_Data, D1, Tmp_B, TW, St_P);
               Stream_B (S_Pos + 1 .. S_Pos + TW) := Tmp_B (1 .. TW);
               S_Pos := S_Pos + TW;
               Encode_H3_Frame (H3_Frame_Data, D2, Tmp_B, TW, St_P);
               Stream_B (S_Pos + 1 .. S_Pos + TW) := Tmp_B (1 .. TW);
               S_Pos := S_Pos + TW;

               Inspect_H3_Request_Fast (Stream_B (1 .. S_Pos), Info_M, Init_B);
               Rem_B := Info_M.Rem_Data_Bytes;
               if Info_M.Consumed_Bytes < S_Pos then
                  declare
                     Tail_Len : constant Natural := S_Pos - Info_M.Consumed_Bytes;
                     Tail_Buf : Byte_Array (1 .. Tail_Len);
                  begin
                     Tail_Buf (1 .. Tail_Len) :=
                       Stream_B (Info_M.Consumed_Bytes + 1 .. S_Pos);
                     Parse_H3_Body_Chunk_Incremental
                       (Chunk_Bytes  => Tail_Buf,
                        Rem_Data     => Rem_B,
                        Body_Out     => Cont_B,
                        Body_Len     => Cont_Len,
                        Consumed     => Cont_Cons,
                        Proto_Error  => Cont_Err,
                        Saw_Trailers => Cont_Tr,
                        Declared_Add => Cont_Add);
                  end;
               end if;
               for I in 1 .. 800 loop
                  Match_M := Match_M and then Init_B (I) = D1 (I);
               end loop;
               for I in 1 .. 700 loop
                  Match_M := Match_M and then Init_B (800 + I) = D2 (I);
               end loop;
               for I in 1 .. 50 loop
                  Match_M := Match_M and then Cont_B (I) = D2 (700 + I);
               end loop;
               Check ("HTTP/3 Inspect_H3_Request_Fast preserves tail beyond 1,500B multi-DATA cap",
                      Info_M.Valid
                      and then Info_M.Proto_Error = 0
                      and then Info_M.Init_Body_Len = Max_Datagram_Size
                      and then Info_M.Rem_Data_Bytes = 50
                      and then Info_M.Total_Data_Bytes = 1_550
                      and then Cont_Err = 0
                      and then Cont_Len = 50
                      and then Rem_B = 0
                      and then Info_M.Consumed_Bytes + Cont_Cons = S_Pos
                      and then Match_M);
            end;
         end;
      end;
   end Run;

end Test_HTTP3_QPACK;
