pragma SPARK_Mode (On);

with Sparquic.Types;  use Sparquic.Types;
with Sparquic.VarInt; use Sparquic.VarInt;

--  Pluggable QUIC module: RFC 9114 HTTP/3 Framing, SETTINGS, GOAWAY,
--  RFC 9218 Extensible Priority Header & PRIORITY_UPDATE Parser (100% Pure SPARK).
package Sparquic.HTTP3 is
   --  RFC 9114 Section 6.2 Unidirectional Stream Types
   H3_Stream_Control   : constant VarInt_Value := 16#00#;
   H3_Stream_Push      : constant VarInt_Value := 16#01#;
   H3_Stream_QPACK_Enc : constant VarInt_Value := 16#02#;
   H3_Stream_QPACK_Dec : constant VarInt_Value := 16#03#;

   --  RFC 9114 Section 7.2 & RFC 9218 HTTP/3 Frame Types
   H3_Frame_Data                 : constant VarInt_Value := 16#00#;
   H3_Frame_Headers              : constant VarInt_Value := 16#01#;
   H3_Frame_Cancel_Push          : constant VarInt_Value := 16#03#;
   H3_Frame_Settings             : constant VarInt_Value := 16#04#;
   H3_Frame_Push_Promise         : constant VarInt_Value := 16#05#;
   H3_Frame_Goaway               : constant VarInt_Value := 16#07#;
   H3_Frame_Max_Push_ID          : constant VarInt_Value := 16#0D#;
   H3_Frame_Priority_Update_Req  : constant VarInt_Value := 16#F0700#;
   H3_Frame_Priority_Update_Push : constant VarInt_Value := 16#F0701#;

   --  RFC 9114 / RFC 9204 / RFC 9220 / RFC 9297 SETTINGS Identifiers
   H3_Setting_QPACK_Max_Table_Capacity : constant VarInt_Value := 16#01#;
   H3_Setting_Max_Field_Section_Size   : constant VarInt_Value := 16#06#;
   H3_Setting_QPACK_Blocked_Streams    : constant VarInt_Value := 16#07#;
   H3_Setting_Enable_Connect_Protocol  : constant VarInt_Value := 16#08#;
   H3_Setting_H3_Datagram              : constant VarInt_Value := 16#33#;

   --  RFC 9114 Section 8.1 HTTP/3 Application Error Codes
   H3_No_Error                : constant U64 := 16#0100#;
   H3_General_Protocol_Error  : constant U64 := 16#0101#;
   H3_Internal_Error          : constant U64 := 16#0102#;
   H3_Stream_Creation_Error   : constant U64 := 16#0103#;
   H3_Closed_Critical_Stream  : constant U64 := 16#0104#;
   H3_Frame_Unexpected        : constant U64 := 16#0105#;
   H3_Frame_Error             : constant U64 := 16#0106#;
   H3_Excessive_Load          : constant U64 := 16#0107#;
   H3_ID_Error                : constant U64 := 16#0108#;
   H3_Settings_Error          : constant U64 := 16#0109#;
   H3_Missing_Settings        : constant U64 := 16#010A#;
   H3_Request_Rejected        : constant U64 := 16#010B#;
   H3_Request_Cancelled       : constant U64 := 16#010C#;
   H3_Request_Incomplete      : constant U64 := 16#010D#;
   H3_Message_Error           : constant U64 := 16#010E#;
   H3_Connect_Error           : constant U64 := 16#010F#;
   H3_Version_Fallback        : constant U64 := 16#0110#;
   H3_QPACK_Decompression_Failed : constant U64 := 16#0200#;

   --  RFC 9114 Section 7.2.8 GREASE identifier check (0x1f * N + 0x21).
   function Is_Grease_ID (V : VarInt_Value) return Boolean is
     (V >= 16#21# and then (V - 16#21#) mod 16#1F# = 0);

   --  RFC 9218 Extensible Prioritization Scheme (urgency 0..7, default 3; incremental).
   subtype H3_Urgency is Natural range 0 .. 7;
   Default_H3_Urgency : constant H3_Urgency := 3;

   type H3_Priority is record
      Urgency     : H3_Urgency := Default_H3_Urgency;
      Incremental : Boolean    := False;
   end record;

   Default_H3_Priority : constant H3_Priority :=
     (Urgency => Default_H3_Urgency, Incremental => False);

   --  RFC 9114 §4.2.2 / §7.2.4.1 aligned advertised, decoded, and reassembly limits.
   H3_Max_Field_Section_Size : constant := 16_384;
   H3_Max_Stream_Accum_Size  : constant := 18_432;

   --  RFC 9110 §4.1 / §15.5.15: request-targets up to Max_H3_Path_Len octets are routed
   --  byte-exactly; longer well-formed :path values are rejected with 414 (URI_Too_Long),
   --  never shortened.  Must equal Sparquic.QPACK.Max_Path_Len (checked in the body).
   Max_H3_Path_Len : constant := 8_192;
   subtype H3_Path_Len is Natural range 0 .. Max_H3_Path_Len;
   subtype H3_Path_Buf is Byte_Array (1 .. Max_H3_Path_Len);

   type H3_Settings is record
      QPACK_Max_Table_Capacity : VarInt_Value := 0;
      Max_Field_Section_Size   : VarInt_Value := H3_Max_Field_Section_Size;
      QPACK_Blocked_Streams    : VarInt_Value := 0;
      Enable_Connect_Protocol  : Boolean      := False;
      H3_Datagram              : Boolean      := True;
   end record;

   Default_H3_Settings : constant H3_Settings :=
     (QPACK_Max_Table_Capacity => 0,
      Max_Field_Section_Size   => H3_Max_Field_Section_Size,
      QPACK_Blocked_Streams    => 0,
      Enable_Connect_Protocol  => False,
      H3_Datagram              => True);

   type H3_Frame_Header is record
      Frame_Type : VarInt_Value := 0;
      Payload_Len : VarInt_Value := 0;
   end record;

   --  Parse RFC 9218 Priority field value (e.g. "u=1, i", "u=0", "i, u=5").
   procedure Parse_Priority_Header
     (Buf  : Byte_Array;
      Len  : Natural;
      Prio : out H3_Priority)
   with
     Pre => Buf'First = 1 and then Len <= Buf'Length;

   --  Decode HTTP/3 frame header (VarInt Type + VarInt Length).
   procedure Decode_Frame_Header
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      Hdr      : out H3_Frame_Header;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= H3_Max_Stream_Accum_Size
       and then Offset >= 1
       and then Last <= Buf'Last
       and then Offset <= Last,
     Post => (if Status = Ok then
                Consumed >= 2 and then Consumed <= Last - Offset + 1
              else
                Consumed = 0);

   --  Encode unidirectional Control Stream initialization: Stream Type 0x00 + SETTINGS frame.
   procedure Encode_Control_Stream_Init
     (Cfg     : H3_Settings;
      Buf     : out Byte_Array;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1 and then Buf'Length >= 64 and then Buf'Length <= Max_Datagram_Size,
     Post   => (if Status = Ok then
                  Written >= 3
                  and then Written <= Buf'Length
                  --  RFC 9114 §6.2.1: control stream type 0x00, first frame SETTINGS (0x04).
                  and then Buf (1) = Byte (H3_Stream_Control)
                  and then Buf (2) = Byte (H3_Frame_Settings)
                else Written = 0);

   --  Validate & decode a peer SETTINGS frame payload (rejects HTTP/2 0x02..0x05 & duplicates).
   procedure Decode_Settings_Payload
     (Payload  : Byte_Array;
      Offset   : Positive;
      Last     : Natural;
      Settings : out H3_Settings;
      Status   : out Status_Code)
   with
     Global => null,
     Pre    => Payload'First = 1
       and then Payload'Length <= H3_Max_Stream_Accum_Size
       and then Last <= Payload'Last,
     Post   => (Status in Ok | Invalid_Header)
       and then (if Offset > Last then Status = Ok and then Settings = Default_H3_Settings);

   --  Encode a single HTTP/3 frame (Type + Length + Payload).
   procedure Encode_H3_Frame
     (Frame_Type : VarInt_Value;
      Payload    : Byte_Array;
      Buf        : out Byte_Array;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= H3_Max_Stream_Accum_Size
       and then Payload'Length <= H3_Max_Stream_Accum_Size,
     Post => (if Status = Ok then
                Written >= 2 + Payload'Length and then Written <= Buf'Length
              else
                Written = 0);

   --  Encode an HTTP/3 GOAWAY frame with the given stream/push ID.
   procedure Encode_Goaway_Frame
     (Last_ID : VarInt_Value;
      Buf     : out Byte_Array;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length >= 16 and then Buf'Length <= Max_Datagram_Size,
     Post => (if Status = Ok then Written >= 3 and then Written <= Buf'Length else Written = 0);

   --  Encode an RFC 9218 PRIORITY_UPDATE frame for a request stream.
   procedure Encode_Priority_Update_Frame
     (Stream_ID : VarInt_Value;
      Prio      : H3_Priority;
      Buf       : out Byte_Array;
      Written   : out Natural;
      Status    : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length >= 32 and then Buf'Length <= Max_Datagram_Size,
     Post => (if Status = Ok then Written >= 4 and then Written <= Buf'Length else Written = 0);

   --  Parse an HTTP/3 request stream payload (HEADERS + optional DATA + GREASE)
   --  and build a complete RFC 9114 HTTP/3 response (HEADERS + DATA) in Out_Buf.
   procedure Handle_H3_Request
     (Req_Bytes : Byte_Array;
      Prio_Out  : out H3_Priority;
      Resp_Buf  : out Byte_Array;
      Resp_Len  : out Natural;
      Handled   : out Boolean)
   with
     Pre  => Req_Bytes'First = 1
       and then Req_Bytes'Length <= H3_Max_Stream_Accum_Size
       and then Resp_Buf'First = 1
       and then Resp_Buf'Length >= 256
       and then Resp_Buf'Length <= Max_Datagram_Size,
     Post => (if Handled then Resp_Len >= 4 and then Resp_Len <= Resp_Buf'Length
              else Resp_Len = 0);

   --  Encode just the HTTP/3 DATA frame header (Type 0x00 + VarInt Length, 2..9 bytes).
   procedure Encode_Data_Frame_Header
     (Payload_Len : U64;
      Buf         : out Byte_Array;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length >= 16 and then Buf'Length <= Max_Datagram_Size,
     Post => (if Status = Ok then Written >= 2 and then Written <= 9 else Written = 0);

   --  Encode an HTTP/3 HEADERS frame wrapping QPACK response headers (:status, content-type, etc.).
   procedure Build_H3_Headers_Frame
     (HTTP_Status        : U16;
      Content_Type       : String;
      Has_Content_Length : Boolean;
      Body_Len           : U64;
      Buf                : out Byte_Array;
      Written            : out Natural;
      Status             : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length >= 160
       and then Buf'Length <= Max_Datagram_Size
       and then Content_Type'Length in 1 .. 64,
     Post => (if Status = Ok then Written >= 4 and then Written <= Buf'Length else Written = 0);

   --  Control-stream frame events (SETTINGS validation, RFC 9218 PRIORITY_UPDATE, GOAWAY).
   type H3_Control_Events is record
      Got_Settings    : Boolean      := False;
      Settings        : H3_Settings  := Default_H3_Settings;
      Has_Prio_Update : Boolean      := False;
      Prio_Stream_ID  : VarInt_Value := 0;
      Prio_Value      : H3_Priority  := Default_H3_Priority;
      Got_Goaway      : Boolean      := False;
      Goaway_ID       : VarInt_Value := 0;
      Error_Code      : U64          := 0;
   end record;

   procedure Process_Control_Stream_Bytes
     (Buf           : Byte_Array;
      Seen_Settings : in out Boolean;
      Events        : out H3_Control_Events)
   with
     Pre => Buf'First = 1 and then Buf'Length <= H3_Max_Stream_Accum_Size;

   procedure Process_Control_Stream_Incremental
     (Buf           : Byte_Array;
      Seen_Settings : in out Boolean;
      Events        : out H3_Control_Events;
      Consumed      : out Natural)
   with
     Global => null,
     Pre    => Buf'First = 1 and then Buf'Length <= H3_Max_Stream_Accum_Size,
     Post   => Consumed <= Buf'Length
       --  SETTINGS-seen state is monotone; a second SETTINGS is never accepted.
       and then (if Seen_Settings'Old then Seen_Settings and then not Events.Got_Settings)
       and then Events.Got_Settings = (Seen_Settings and then not Seen_Settings'Old)
       --  RFC 9114 §6.2.1: no control frame is consumed before SETTINGS.
       and then (if Consumed > 0 then Seen_Settings)
       and then (if Events.Error_Code = H3_Missing_Settings then
                   not Seen_Settings'Old and then not Seen_Settings);

   --  Incremental HTTP/3 request stream start & continuation parsers (O(1) RAM multi-MB bodies).
   type H3_Request_Start_Info is record
      Valid              : Boolean               := False;
      Bad_Headers        : Boolean               := False;
      Header_Too_Large   : Boolean               := False;
      URI_Too_Long       : Boolean               := False;
      Proto_Error        : U64                   := 0;
      Is_Head            : Boolean               := False;
      Is_Post_Put        : Boolean               := False;
      Has_Content_Length : Boolean               := False;
      Content_Length     : U64                   := 0;
      Total_Data_Bytes   : U64                   := 0;
      Saw_Trailers       : Boolean               := False;
      Consumed_Bytes     : Natural               := 0;
      Path               : H3_Path_Buf           := [others => 0];
      Path_Len           : H3_Path_Len           := 0;
      Prio               : H3_Priority           := Default_H3_Priority;
      Init_Body          : Datagram_Buffer       := [others => 0];
      Init_Body_Len      : Natural               := 0;
      Rem_Data_Bytes     : U64                   := 0;
   end record;

   procedure Inspect_H3_Request_Start
     (Req_Bytes : Byte_Array;
      Info      : out H3_Request_Start_Info)
   with
     Global => null,
     Pre    => Req_Bytes'First = 1 and then Req_Bytes'Length <= H3_Max_Stream_Accum_Size,
     Post   => Info.Path_Len <= Max_H3_Path_Len
       and then Info.Init_Body_Len <= Max_Datagram_Size
       and then Info.Consumed_Bytes <= Req_Bytes'Length
       and then (if Info.Header_Too_Large then Info.Valid and then Info.Proto_Error = 0)
       and then (if Info.URI_Too_Long then
                   Info.Valid and then Info.Proto_Error = 0 and then not Info.Header_Too_Large)
       and then (if Info.Proto_Error /= 0 then not Info.Valid);

   type H3_Fast_Request_Info is record
      Valid              : Boolean               := False;
      Bad_Headers        : Boolean               := False;
      Header_Too_Large   : Boolean               := False;
      URI_Too_Long       : Boolean               := False;
      Proto_Error        : U64                   := 0;
      Is_Head            : Boolean               := False;
      Is_Post_Put        : Boolean               := False;
      Has_Content_Length : Boolean               := False;
      Content_Length     : U64                   := 0;
      Total_Data_Bytes   : U64                   := 0;
      Saw_Trailers       : Boolean               := False;
      Consumed_Bytes     : Natural               := 0;
      Path               : H3_Path_Buf           := [others => 0];
      Path_Len           : H3_Path_Len           := 0;
      Prio               : H3_Priority           := Default_H3_Priority;
      Init_Body_Len      : Natural               := 0;
      Rem_Data_Bytes     : U64                   := 0;
   end record;

   procedure Inspect_H3_Request_Fast
     (Req_Bytes : Byte_Array;
      Info      : out H3_Fast_Request_Info;
      Init_Body : in out Datagram_Buffer)
   with
     Global => null,
     Pre    => Req_Bytes'First = 1 and then Req_Bytes'Length <= H3_Max_Stream_Accum_Size,
     Post   => Info.Path_Len <= Max_H3_Path_Len
       and then Info.Init_Body_Len <= Max_Datagram_Size
       and then Info.Consumed_Bytes <= Req_Bytes'Length
       --  An oversized-but-valid header block or request-target is reported as a
       --  resource rejection (431 / 414), never as a protocol error and never by
       --  shortening the path; any protocol error invalidates the request.
       and then (if Info.Header_Too_Large then Info.Valid and then Info.Proto_Error = 0)
       and then (if Info.URI_Too_Long then
                   Info.Valid and then Info.Proto_Error = 0 and then not Info.Header_Too_Large)
       and then (if Info.Proto_Error /= 0 then not Info.Valid);

   procedure Parse_H3_Body_Chunk
     (Chunk_Bytes : Byte_Array;
      Rem_Data    : in out U64;
      Body_Out    : out Datagram_Buffer;
      Body_Len    : out Natural;
      Proto_Error : out U64)
   with
     Pre  => Chunk_Bytes'First = 1 and then Chunk_Bytes'Length <= H3_Max_Stream_Accum_Size,
     Post => Body_Len <= Max_Datagram_Size;

   procedure Parse_H3_Body_Chunk_Incremental
     (Chunk_Bytes  : Byte_Array;
      Rem_Data     : in out U64;
      Body_Out     : out Datagram_Buffer;
      Body_Len     : out Natural;
      Consumed     : out Natural;
      Proto_Error  : out U64;
      Saw_Trailers : in out Boolean;
      Declared_Add : out U64)
   with
     Pre  => Chunk_Bytes'First = 1 and then Chunk_Bytes'Length <= H3_Max_Stream_Accum_Size,
     Post => Body_Len <= Max_Datagram_Size and then Consumed <= Chunk_Bytes'Length;

   --  Byte admissible in a sanitized static path (printable ASCII, no backslash).
   function Is_Safe_Path_Byte (B : Byte) return Boolean is
     (B >= 32 and then B < 127 and then B /= Character'Pos ('\'));

   --  Independent traversal-freedom model of a sanitized relative path P (1 .. Len):
   --  admissible bytes only; no leading '/' or '.'; no trailing '/'; and no "//" or "/."
   --  (hence no "..", "./", or dot-file path segment can appear).
   function Is_Traversal_Free_Path (P : Byte_Array; Len : Natural) return Boolean is
     (P'First = 1
      and then Len in 1 .. 128
      and then Len <= P'Length
      and then (for all I in 1 .. Len => Is_Safe_Path_Byte (P (I)))
      and then P (1) /= Character'Pos ('/')
      and then P (1) /= Character'Pos ('.')
      and then P (Len) /= Character'Pos ('/')
      and then (for all I in 1 .. Len - 1 =>
                  (if P (I) = Character'Pos ('/') then
                     P (I + 1) /= Character'Pos ('/')
                     and then P (I + 1) /= Character'Pos ('.'))))
   with Ghost;

   --  Sanitize URL path into a safe relative path (strips ?/#, maps "/" -> "index.html",
   --  rejects "..", "\\", "//", dotfiles, NUL, and control characters).
   procedure Sanitize_Static_Path
     (Raw_Path   : Byte_Array;
      Raw_Len    : Natural;
      Clean_Path : out Byte_Array;
      Clean_Len  : out Natural;
      Safe       : out Boolean)
   with
     Global => null,
     Pre    => Raw_Path'First = 1
       and then Raw_Len <= Raw_Path'Length
       and then Clean_Path'First = 1
       and then Clean_Path'Length >= 128,
     Post   => (if Safe then
                  Clean_Len in 1 .. 128
                  and then Is_Traversal_Free_Path (Clean_Path, Clean_Len)
                else
                  Clean_Len = 0
                  and then (for all I in Clean_Path'Range => Clean_Path (I) = 0));

   function Detect_MIME_Type
     (Clean_Path : Byte_Array;
      Clean_Len  : Natural) return String
   with
     Pre  => Clean_Path'First = 1 and then Clean_Len <= Clean_Path'Length,
     Post => Detect_MIME_Type'Result'Length in 1 .. 64;

   --  Format Prometheus text exposition metrics into Out_Buf (1 .. Out_Len).
   procedure Format_Prometheus_Metrics
     (Packets_Rx       : U64;
      Packets_Tx       : U64;
      Handshakes_Ok    : U64;
      Active_Conns     : U64;
      Retries_Sent     : U64;
      Version_Negs     : U64;
      Stateless_Resets : U64;
      Replay_Drops     : U64;
      Key_Updates      : U64;
      PTO_Retransmits  : U64;
      Send_Errors      : U64;
      Out_Buf          : out Byte_Array;
      Out_Len          : out Natural)
   with
     Pre  => Out_Buf'First = 1 and then Out_Buf'Length >= 1024 and then Out_Buf'Length <= Max_Datagram_Size,
     Post => Out_Len in 1 .. Out_Buf'Length;

end Sparquic.HTTP3;
