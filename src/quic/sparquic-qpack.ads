pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC module: RFC 9204 QPACK (Static-Only Zero-Dynamic-RAM Profile)
--  with complete 99-entry RFC 9204 Appendix A static table and complete
--  256-symbol RFC 7541 Appendix B canonical Huffman decoder (100% Pure SPARK).
package Sparquic.QPACK is
   Static_Table_Size : constant := 99;
   subtype Static_Index is Natural range 0 .. Static_Table_Size - 1;

   Max_Header_Name_Len : constant := 64;
   Max_Header_Val_Len  : constant := 256;
   Max_Header_Count    : constant := 16;

   subtype Header_Name_Len is Natural range 0 .. Max_Header_Name_Len;
   subtype Header_Val_Len  is Natural range 0 .. Max_Header_Val_Len;
   subtype Header_Name_Buf is Byte_Array (1 .. Max_Header_Name_Len);
   subtype Header_Val_Buf  is Byte_Array (1 .. Max_Header_Val_Len);
   subtype Header_Index    is Positive range 1 .. Max_Header_Count;
   subtype Header_Count    is Natural  range 0 .. Max_Header_Count;
   subtype Prefix_Bits     is Positive range 1 .. 8;

   type Header_Field is record
      Name      : Header_Name_Buf := [others => 0];
      Name_Len  : Header_Name_Len := 0;
      Value     : Header_Val_Buf  := [others => 0];
      Value_Len : Header_Val_Len  := 0;
   end record;

   Empty_Header : constant Header_Field :=
     (Name      => [others => 0],
      Name_Len  => 0,
      Value     => [others => 0],
      Value_Len => 0);

   type Header_Array is array (Header_Index) of Header_Field;

   type Decoded_Headers is record
      Fields        : Header_Array    := [others => Empty_Header];
      Count         : Header_Count    := 0;
      Has_Method    : Boolean         := False;
      Method        : Header_Name_Buf := [others => 0];
      Method_Len    : Header_Name_Len := 0;
      Has_Path      : Boolean         := False;
      Path          : Header_Val_Buf  := [others => 0];
      Path_Len      : Header_Val_Len  := 0;
      Has_Scheme    : Boolean         := False;
      Scheme        : Header_Name_Buf := [others => 0];
      Scheme_Len    : Header_Name_Len := 0;
      Has_Authority : Boolean         := False;
      Authority     : Header_Val_Buf  := [others => 0];
      Authority_Len : Header_Val_Len  := 0;
      Has_Host      : Boolean         := False;
      Host          : Header_Val_Buf  := [others => 0];
      Host_Len      : Header_Val_Len  := 0;
      Has_Priority  : Boolean         := False;
      Priority      : Header_Name_Buf := [others => 0];
      Priority_Len  : Header_Name_Len := 0;
      Has_Status         : Boolean         := False;
      Status_Code        : U16             := 0;
      Has_Protocol       : Boolean         := False;
      Has_Content_Length : Boolean         := False;
      Content_Length     : U64             := 0;
      Saw_Regular        : Boolean         := False;
      Semantic_Error     : Boolean         := False;
   end record;

   Empty_Decoded_Headers : constant Decoded_Headers :=
     (Fields             => [others => Empty_Header],
      Count              => 0,
      Has_Method         => False,
      Method             => [others => 0],
      Method_Len         => 0,
      Has_Path           => False,
      Path               => [others => 0],
      Path_Len           => 0,
      Has_Scheme         => False,
      Scheme             => [others => 0],
      Scheme_Len         => 0,
      Has_Authority      => False,
      Authority          => [others => 0],
      Authority_Len      => 0,
      Has_Host           => False,
      Host               => [others => 0],
      Host_Len           => 0,
      Has_Priority       => False,
      Priority           => [others => 0],
      Priority_Len       => 0,
      Has_Status         => False,
      Status_Code        => 0,
      Has_Protocol       => False,
      Has_Content_Length => False,
      Content_Length     => 0,
      Saw_Regular        => False,
      Semantic_Error     => False);

   --  RFC 9204 Appendix A static table lookup (indices 0 .. 98).
   procedure Lookup_Static
     (Idx       : Static_Index;
      Name      : out Header_Name_Buf;
      Name_Len  : out Header_Name_Len;
      Value     : out Header_Val_Buf;
      Value_Len : out Header_Val_Len);

   --  RFC 7541 Section 5.1 prefix integer encoder/decoder.
   procedure Encode_Prefixed_Int
     (Value      : U64;
      N_Bits     : Prefix_Bits;
      Prefix_Tag : Byte;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Pre  => Offset >= Buf'First and then Offset <= Buf'Last and then Buf'Last < Positive'Last,
     Post => (if Status = Ok then
                Written >= 1 and then Written <= Buf'Last - Offset + 1
              else
                Written = 0);

   procedure Decode_Prefixed_Int
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      N_Bits   : Prefix_Bits;
      Value    : out U64;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Offset >= Buf'First
       and then Last <= Buf'Last
       and then Offset <= Last
       and then Last < Positive'Last,
     Post => (if Status = Ok then
                Consumed >= 1 and then Consumed <= Last - Offset + 1
              else
                Consumed = 0);

   --  RFC 7541 Appendix B canonical Huffman decoder.
   procedure Decode_Huffman
     (Src     : Byte_Array;
      Dst     : out Byte_Array;
      Out_Len : out Natural;
      Status  : out Status_Code)
   with
     Pre  => Dst'Length > 0 and then Dst'Last < Positive'Last,
     Post => (if Status = Ok then Out_Len <= Dst'Length else Out_Len = 0);

   --  RFC 9204 Section 4.5 static-only field section decoder (RIC=0, Delta Base=0).
   procedure Decode_Field_Section
     (Buf     : Byte_Array;
      Result  : out Decoded_Headers;
      Status  : out Status_Code)
   with
     Pre => Buf'Last < Positive'Last;

   --  Compact zero-array HTTP/3 request/trailer header summary (skips 5.2 KiB Fields copy).
   type Request_Header_Summary is record
      Has_Method     : Boolean         := False;
      Method         : Header_Name_Buf := [others => 0];
      Method_Len     : Header_Name_Len := 0;
      Has_Path       : Boolean         := False;
      Path           : Header_Val_Buf  := [others => 0];
      Path_Len       : Header_Val_Len  := 0;
      Has_Scheme     : Boolean         := False;
      Scheme_Len     : Header_Name_Len := 0;
      Has_Authority  : Boolean         := False;
      Authority      : Header_Val_Buf  := [others => 0];
      Authority_Len  : Header_Val_Len  := 0;
      Has_Host       : Boolean         := False;
      Host           : Header_Val_Buf  := [others => 0];
      Host_Len       : Header_Val_Len  := 0;
      Has_Priority   : Boolean         := False;
      Priority       : Header_Name_Buf := [others => 0];
      Priority_Len   : Header_Name_Len := 0;
      Has_Status         : Boolean         := False;
      Has_Protocol       : Boolean         := False;
      Has_Content_Length : Boolean         := False;
      Content_Length     : U64             := 0;
      Saw_Regular        : Boolean         := False;
      Semantic_Error     : Boolean         := False;
   end record;

   --  RFC 9114 §4.3.1 / RFC 9110 §7.2 / RFC 3986 §3.2 authority & Host syntax and agreement.
   function Is_Valid_Authority_Value (Buf : Byte_Array; Len : Natural) return Boolean
   with
     Pre => Buf'First = 1 and then Len <= Buf'Length and then Buf'Last < Positive'Last;

   function Authority_Equals_Host
     (Auth     : Header_Val_Buf;
      Auth_Len : Header_Val_Len;
      Host     : Header_Val_Buf;
      Host_Len : Header_Val_Len) return Boolean;

   procedure Decode_Request_Field_Section
     (Buf     : Byte_Array;
      Result  : out Request_Header_Summary;
      Status  : out Status_Code)
   with
     Pre => Buf'Last < Positive'Last;

   --  Encode an HTTP/3 response QPACK field section (RIC=0, Delta Base=0):
   --  :status, content-type: text/plain;charset=utf-8, content-length, server: spark-quic-h3.
   procedure Encode_Response_Headers
     (HTTP_Status : U16;
      Body_Len    : Natural;
      Buf         : out Byte_Array;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length >= 64 and then Buf'Last < Positive'Last,
     Post => (if Status = Ok then Written >= 4 and then Written <= Buf'Length else Written = 0);

   --  Extended HTTP/3 response QPACK encoder supporting custom MIME content-type,
   --  64-bit content-length, and streaming mode (Has_Content_Length = False).
   procedure Encode_Response_Headers_Ex
     (HTTP_Status        : U16;
      Content_Type       : String;
      Has_Content_Length : Boolean;
      Body_Len           : U64;
      Buf                : out Byte_Array;
      Written            : out Natural;
      Status             : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length >= 96
       and then Buf'Last < Positive'Last
       and then Content_Type'Length in 1 .. Max_Header_Name_Len,
     Post => (if Status = Ok then Written >= 4 and then Written <= Buf'Length else Written = 0);

   --  Encode an HTTP/3 request QPACK field section (for client & self-tests).
   procedure Encode_Request_Headers
     (Method    : String;
      Scheme    : String;
      Authority : String;
      Path      : String;
      Priority  : String;
      Buf       : out Byte_Array;
      Written   : out Natural;
      Status    : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length >= 64
       and then Buf'Last < Positive'Last
       and then Method'Length in 1 .. Max_Header_Name_Len
       and then Scheme'Length in 1 .. Max_Header_Name_Len
       and then Authority'Length <= Max_Header_Val_Len
       and then Path'Length in 1 .. Max_Header_Val_Len
       and then Priority'Length <= Max_Header_Name_Len,
     Post => (if Status = Ok then Written >= 4 and then Written <= Buf'Length else Written = 0);
end Sparquic.QPACK;
