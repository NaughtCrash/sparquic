pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package body Sparquic.QPACK is

   --  RFC 7541 Appendix B Canonical Huffman Decode Tables (5..30 bit lengths, 256 symbols).
   subtype Huff_Bit_Len is Positive range 5 .. 30;
   type Huff_U32_Table is array (Huff_Bit_Len) of U32;
   type Huff_Count_Table is array (Huff_Bit_Len) of Natural;
   type Huff_Sym_Table is array (Natural range 0 .. 255) of Byte;

   Len_First_Code : constant Huff_U32_Table :=
     [5  => 16#0#,        6  => 16#14#,       7  => 16#5C#,
      8  => 16#F8#,       9  => 16#0#,        10 => 16#3F8#,
      11 => 16#7FA#,      12 => 16#FFA#,      13 => 16#1FF8#,
      14 => 16#3FFC#,     15 => 16#7FFC#,     16 => 16#0#,
      17 => 16#0#,        18 => 16#0#,        19 => 16#7FFF0#,
      20 => 16#FFFE6#,    21 => 16#1FFFDC#,   22 => 16#3FFFD2#,
      23 => 16#7FFFD8#,   24 => 16#FFFFEA#,   25 => 16#1FFFFEC#,
      26 => 16#3FFFFE0#,  27 => 16#7FFFFDE#,  28 => 16#FFFFFE2#,
      29 => 16#0#,        30 => 16#3FFFFFFC#];

   Len_Count : constant Huff_Count_Table :=
     [5  => 10, 6  => 26, 7  => 32, 8  => 6,  9  => 0,  10 => 5,
      11 => 3,  12 => 2,  13 => 6,  14 => 2,  15 => 3,  16 => 0,
      17 => 0,  18 => 0,  19 => 3,  20 => 8,  21 => 13, 22 => 26,
      23 => 29, 24 => 12, 25 => 4,  26 => 15, 27 => 19, 28 => 29,
      29 => 0,  30 => 3];

   Len_Base_Idx : constant Huff_Count_Table :=
     [5  => 0,   6  => 10,  7  => 36,  8  => 68,  9  => 74,  10 => 74,
      11 => 79,  12 => 82,  13 => 84,  14 => 90,  15 => 92,  16 => 95,
      17 => 95,  18 => 95,  19 => 95,  20 => 98,  21 => 106, 22 => 119,
      23 => 145, 24 => 174, 25 => 186, 26 => 190, 27 => 205, 28 => 224,
      29 => 253, 30 => 253];

   Sym_Order : constant Huff_Sym_Table :=
     [48,  49,  50,  97,  99,  101, 105, 111, 115, 116, 32,  37,  45,  46,  47,  51,
      52,  53,  54,  55,  56,  57,  61,  65,  95,  98,  100, 102, 103, 104, 108, 109,
      110, 112, 114, 117, 58,  66,  67,  68,  69,  70,  71,  72,  73,  74,  75,  76,
      77,  78,  79,  80,  81,  82,  83,  84,  85,  86,  87,  89,  106, 107, 113, 118,
      119, 120, 121, 122, 38,  42,  44,  59,  88,  90,  33,  34,  40,  41,  63,  39,
      43,  124, 35,  62,  0,   36,  64,  91,  93,  126, 94,  125, 60,  96,  123, 92,
      195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177,
      179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160,
      163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232,
      233, 1,   135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157,
      158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191, 197, 231, 239, 9,   142,
      144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193,
      200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211,
      212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254,
      2,   3,   4,   5,   6,   7,   8,   11,  12,  14,  15,  16,  17,  18,  19,  20,
      21,  23,  24,  25,  26,  27,  28,  29,  30,  31,  127, 220, 249, 10,  13,  22];

   procedure Copy_Str_To_Name
     (S   : String;
      Dst : out Header_Name_Buf;
      Len : out Header_Name_Len)
   with
     Pre  => S'Length <= Max_Header_Name_Len,
     Post => Len = S'Length
   is
   begin
      Dst := [others => 0];
      Len := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (Len = S'Length);
         Dst (I) := Byte (Character'Pos (S (S'First + (I - 1))));
      end loop;
   end Copy_Str_To_Name;

   procedure Copy_Str_To_Val
     (S   : String;
      Dst : out Header_Val_Buf;
      Len : out Header_Val_Len)
   with
     Pre  => S'Length <= Max_Header_Val_Len,
     Post => Len = S'Length
   is
   begin
      Dst := [others => 0];
      Len := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (Len = S'Length);
         Dst (I) := Byte (Character'Pos (S (S'First + (I - 1))));
      end loop;
   end Copy_Str_To_Val;

   function Bytes_Equal_Str
     (Buf : Byte_Array;
      Len : Natural;
      S   : String) return Boolean
   with
     Pre => Buf'First = 1 and then Len <= Buf'Length
   is
   begin
      if Len /= S'Length then
         return False;
      end if;
      for I in 1 .. Len loop
         if Buf (I) /= Byte (Character'Pos (S (S'First + (I - 1)))) then
            return False;
         end if;
      end loop;
      return True;
   end Bytes_Equal_Str;

   function Static_Name_Of (Idx : Static_Index) return String is
     (case Idx is
         when 0  => ":authority",
         when 1  => ":path",
         when 2  => "age",
         when 3  => "content-disposition",
         when 4  => "content-length",
         when 5  => "cookie",
         when 6  => "date",
         when 7  => "etag",
         when 8  => "if-modified-since",
         when 9  => "if-none-match",
         when 10 => "last-modified",
         when 11 => "link",
         when 12 => "location",
         when 13 => "referer",
         when 14 => "set-cookie",
         when 15 .. 21 => ":method",
         when 22 .. 23 => ":scheme",
         when 24 .. 28 => ":status",
         when 29 .. 30 => "accept",
         when 31 => "accept-encoding",
         when 32 => "accept-ranges",
         when 33 .. 34 => "access-control-allow-headers",
         when 35 => "access-control-allow-origin",
         when 36 .. 41 => "cache-control",
         when 42 .. 43 => "content-encoding",
         when 44 .. 54 => "content-type",
         when 55 => "range",
         when 56 .. 58 => "strict-transport-security",
         when 59 .. 60 => "vary",
         when 61 => "x-content-type-options",
         when 62 => "x-xss-protection",
         when 63 .. 71 => ":status",
         when 72 => "accept-language",
         when 73 .. 74 => "access-control-allow-credentials",
         when 75 => "access-control-allow-headers",
         when 76 .. 78 => "access-control-allow-methods",
         when 79 => "access-control-expose-headers",
         when 80 => "access-control-request-headers",
         when 81 .. 82 => "access-control-request-method",
         when 83 => "alt-svc",
         when 84 => "authorization",
         when 85 => "content-security-policy",
         when 86 => "early-data",
         when 87 => "expect-ct",
         when 88 => "forwarded",
         when 89 => "if-range",
         when 90 => "origin",
         when 91 => "purpose",
         when 92 => "server",
         when 93 => "timing-allow-origin",
         when 94 => "upgrade-insecure-requests",
         when 95 => "user-agent",
         when 96 => "x-forwarded-for",
         when 97 .. 98 => "x-frame-options")
   with
     Post => Static_Name_Of'Result'Length <= Max_Header_Name_Len;

   procedure Lookup_Static
     (Idx       : Static_Index;
      Name      : out Header_Name_Buf;
      Name_Len  : out Header_Name_Len;
      Value     : out Header_Val_Buf;
      Value_Len : out Header_Val_Len)
   is
      procedure Set (N : String; V : String)
      with
        Pre  => N'Length <= Max_Header_Name_Len and then V'Length <= Max_Header_Val_Len,
        Post => Name_Len = N'Length
      is
      begin
         Copy_Str_To_Name (N, Name, Name_Len);
         Copy_Str_To_Val (V, Value, Value_Len);
      end Set;
   begin
      case Idx is
         when 0  => Set (":authority", "");
         when 1  => Set (":path", "/");
         when 2  => Set ("age", "0");
         when 3  => Set ("content-disposition", "");
         when 4  => Set ("content-length", "0");
         when 5  => Set ("cookie", "");
         when 6  => Set ("date", "");
         when 7  => Set ("etag", "");
         when 8  => Set ("if-modified-since", "");
         when 9  => Set ("if-none-match", "");
         when 10 => Set ("last-modified", "");
         when 11 => Set ("link", "");
         when 12 => Set ("location", "");
         when 13 => Set ("referer", "");
         when 14 => Set ("set-cookie", "");
         when 15 => Set (":method", "CONNECT");
         when 16 => Set (":method", "DELETE");
         when 17 => Set (":method", "GET");
         when 18 => Set (":method", "HEAD");
         when 19 => Set (":method", "OPTIONS");
         when 20 => Set (":method", "POST");
         when 21 => Set (":method", "PUT");
         when 22 => Set (":scheme", "http");
         when 23 => Set (":scheme", "https");
         when 24 => Set (":status", "103");
         when 25 => Set (":status", "200");
         when 26 => Set (":status", "304");
         when 27 => Set (":status", "404");
         when 28 => Set (":status", "503");
         when 29 => Set ("accept", "*/*");
         when 30 => Set ("accept", "application/dns-message");
         when 31 => Set ("accept-encoding", "gzip, deflate, br");
         when 32 => Set ("accept-ranges", "bytes");
         when 33 => Set ("access-control-allow-headers", "cache-control");
         when 34 => Set ("access-control-allow-headers", "content-type");
         when 35 => Set ("access-control-allow-origin", "*");
         when 36 => Set ("cache-control", "max-age=0");
         when 37 => Set ("cache-control", "max-age=2592000");
         when 38 => Set ("cache-control", "max-age=604800");
         when 39 => Set ("cache-control", "no-cache");
         when 40 => Set ("cache-control", "no-store");
         when 41 => Set ("cache-control", "public, max-age=31536000");
         when 42 => Set ("content-encoding", "br");
         when 43 => Set ("content-encoding", "gzip");
         when 44 => Set ("content-type", "application/dns-message");
         when 45 => Set ("content-type", "application/javascript");
         when 46 => Set ("content-type", "application/json");
         when 47 => Set ("content-type", "application/x-www-form-urlencoded");
         when 48 => Set ("content-type", "image/gif");
         when 49 => Set ("content-type", "image/jpeg");
         when 50 => Set ("content-type", "image/png");
         when 51 => Set ("content-type", "text/css");
         when 52 => Set ("content-type", "text/html; charset=utf-8");
         when 53 => Set ("content-type", "text/plain");
         when 54 => Set ("content-type", "text/plain;charset=utf-8");
         when 55 => Set ("range", "bytes=0-");
         when 56 => Set ("strict-transport-security", "max-age=31536000");
         when 57 => Set ("strict-transport-security", "max-age=31536000; includesubdomains");
         when 58 => Set ("strict-transport-security",
                         "max-age=31536000; includesubdomains; preload");
         when 59 => Set ("vary", "accept-encoding");
         when 60 => Set ("vary", "origin");
         when 61 => Set ("x-content-type-options", "nosniff");
         when 62 => Set ("x-xss-protection", "1; mode=block");
         when 63 => Set (":status", "100");
         when 64 => Set (":status", "204");
         when 65 => Set (":status", "206");
         when 66 => Set (":status", "302");
         when 67 => Set (":status", "400");
         when 68 => Set (":status", "403");
         when 69 => Set (":status", "421");
         when 70 => Set (":status", "425");
         when 71 => Set (":status", "500");
         when 72 => Set ("accept-language", "");
         when 73 => Set ("access-control-allow-credentials", "FALSE");
         when 74 => Set ("access-control-allow-credentials", "TRUE");
         when 75 => Set ("access-control-allow-headers", "*");
         when 76 => Set ("access-control-allow-methods", "get");
         when 77 => Set ("access-control-allow-methods", "get, post, options");
         when 78 => Set ("access-control-allow-methods", "options");
         when 79 => Set ("access-control-expose-headers", "content-length");
         when 80 => Set ("access-control-request-headers", "content-type");
         when 81 => Set ("access-control-request-method", "get");
         when 82 => Set ("access-control-request-method", "post");
         when 83 => Set ("alt-svc", "clear");
         when 84 => Set ("authorization", "");
         when 85 => Set ("content-security-policy",
                         "script-src 'none'; object-src 'none'; base-uri 'none'");
         when 86 => Set ("early-data", "1");
         when 87 => Set ("expect-ct", "");
         when 88 => Set ("forwarded", "");
         when 89 => Set ("if-range", "");
         when 90 => Set ("origin", "");
         when 91 => Set ("purpose", "prefetch");
         when 92 => Set ("server", "");
         when 93 => Set ("timing-allow-origin", "*");
         when 94 => Set ("upgrade-insecure-requests", "1");
         when 95 => Set ("user-agent", "");
         when 96 => Set ("x-forwarded-for", "");
         when 97 => Set ("x-frame-options", "deny");
         when 98 => Set ("x-frame-options", "sameorigin");
      end case;
   end Lookup_Static;

   procedure Lemma_Prefixed_Int_Single_Byte
     (Value      : U64;
      N_Bits     : Prefix_Bits;
      Prefix_Tag : Byte)
   is
   begin
      pragma Assert ((Byte (Value) and Prefix_Mask (N_Bits)) = Byte (Value));
      pragma Assert ((Prefix_Tag and (not Prefix_Mask (N_Bits)) and Prefix_Mask (N_Bits)) = 0);
   end Lemma_Prefixed_Int_Single_Byte;

   procedure Encode_Prefixed_Int
     (Value      : U64;
      N_Bits     : Prefix_Bits;
      Prefix_Tag : Byte;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Mask : constant Byte := Prefix_Mask (N_Bits);
      MaxP : constant U64  := U64 (Mask);
      RemV : U64;
      Pos  : Positive := Offset;
   begin
      Written := 0;
      Status  := Buffer_Too_Small;

      if Value < MaxP then
         Buf (Offset) := (Prefix_Tag and (not Mask)) or Byte (Value);
         Written := 1;
         Status  := Ok;
         return;
      end if;

      Buf (Offset) := (Prefix_Tag and (not Mask)) or Mask;
      RemV := Value - MaxP;

      for Step in 1 .. 10 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Buf'Last);
         pragma Loop_Invariant (Pos - Offset < Step);
         if Pos = Buf'Last then
            Written := 0;
            Status  := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + 1;
         if RemV < 128 then
            Buf (Pos) := Byte (RemV);
            Written := Pos - Offset + 1;
            Status  := Ok;
            return;
         else
            Buf (Pos) := Byte (RemV and 16#7F#) or 16#80#;
            RemV := RemV / 128;
         end if;
      end loop;
   end Encode_Prefixed_Int;

   procedure Decode_Prefixed_Int
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      N_Bits   : Prefix_Bits;
      Value    : out U64;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      Mask  : constant Byte := Prefix_Mask (N_Bits);
      MaxP  : constant U64  := U64 (Mask);
      First : constant U64  := U64 (Buf (Offset) and Mask);
      Acc   : U64;
      Shift : Natural := 0;
      Pos   : Positive := Offset;
      B     : Byte;
      Add_V : U64;
   begin
      Value    := 0;
      Consumed := 0;
      Status   := Invalid_Header;

      if First < MaxP then
         Value    := First;
         Consumed := 1;
         Status   := Ok;
         return;
      end if;

      Acc := MaxP;
      for Step in 1 .. 9 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Last);
         pragma Loop_Invariant (Shift = (Step - 1) * 7);
         if Pos = Last then
            return;
         end if;
         Pos := Pos + 1;
         B   := Buf (Pos);
         if Shift >= 56 and then (B and 16#7F#) > 127 then
            return;
         end if;
         Add_V := U64 (Shift_Left (Unsigned_64 (B and 16#7F#), Shift));
         if Acc > U64'Last - Add_V then
            return;
         end if;
         Acc := Acc + Add_V;
         if (B and 16#80#) = 0 then
            Value    := Acc;
            Consumed := Pos - Offset + 1;
            Status   := Ok;
            return;
         end if;
         Shift := Shift + 7;
      end loop;
   end Decode_Prefixed_Int;

   procedure Decode_Huffman
     (Src     : Byte_Array;
      Dst     : out Byte_Array;
      Out_Len : out Natural;
      Status  : out Status_Code)
   is
      Acc      : U32     := 0;
      Bits     : Natural := 0;
      W_Len    : Natural := 0;
      Overflow : Boolean := False;
      B        : Byte;
      Bit      : U32;
      First    : U32;
      Cnt      : Natural;
      Diff     : U32;
      Idx      : Natural;
   begin
      Dst     := [others => 0];
      Out_Len := 0;
      Status  := Invalid_Header;

      for I in Src'Range loop
         pragma Loop_Invariant (W_Len <= Dst'Length);
         pragma Loop_Invariant (Bits <= 30);
         B := Src (I);
         for Bit_Idx in reverse 0 .. 7 loop
            pragma Loop_Invariant (W_Len <= Dst'Length);
            pragma Loop_Invariant (Bits <= 30);
            if Bits = 30 then
               --  30-bit EOS or invalid code
               return;
            end if;
            Bit  := U32 (Shift_Right (Unsigned_8 (B), Bit_Idx) and 1);
            Acc  := (Acc * 2) or Bit;
            Bits := Bits + 1;
            if Bits >= 5 then
               Cnt := Len_Count (Bits);
               if Cnt > 0 then
                  First := Len_First_Code (Bits);
                  if Acc >= First and then Acc - First < U32 (Cnt) then
                     Diff := Acc - First;
                     Idx  := Len_Base_Idx (Bits) + Natural (Diff);
                     if Idx > 255 then
                        return;
                     end if;
                     if Overflow or else W_Len >= Dst'Length then
                        Overflow := True;
                     else
                        W_Len := W_Len + 1;
                        Dst (Dst'First + W_Len - 1) := Sym_Order (Idx);
                     end if;
                     Acc  := 0;
                     Bits := 0;
                  end if;
               end if;
            end if;
         end loop;
      end loop;

      --  RFC 7541 Section 5.2: trailing padding must be strictly < 8 bits and all 1s.
      if Bits > 7 then
         return;
      end if;
      if Bits > 0 then
         declare
            Pad_Mask : constant U32 := U32 (Shift_Left (Unsigned_32 (1), Bits) - 1);
         begin
            if Acc /= Pad_Mask then
               return;
            end if;
         end;
      end if;

      if Overflow then
         Dst     := [others => 0];
         Out_Len := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Out_Len := W_Len;
      Status  := Ok;
   end Decode_Huffman;

   --  Streaming O(1)-space QPACK string validator & RFC 9110 §5.5 field-value checker.
   --  Verifies QPACK length prefix, full RFC 7541 Huffman bit stream + padding,
   --  and RFC 9110 field character / leading-trailing OWS rules without allocating
   --  any scratch buffer, returning exact Decoded_Len up to Max_Field_Section_Size + 1.
   procedure Validate_QPACK_String
     (Buf         : Byte_Array;
      Offset      : Positive;
      Last        : Positive;
      N_Bits      : Prefix_Bits;
      Huff_Bit    : Byte;
      Decoded_Len : out Natural;
      Field_Valid : out Boolean;
      Consumed    : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Offset >= Buf'First
       and then Last <= Buf'Last
       and then Offset <= Last
       and then Last < Positive'Last,
     Post => (if Status = Ok then
                Consumed >= 1
                and then Consumed <= Last - Offset + 1
                and then Decoded_Len <= Max_Field_Section_Size + 1
              else
                Decoded_Len = 0 and then Consumed = 0)
   is
      Is_Huff   : constant Boolean := (Buf (Offset) and Huff_Bit) /= 0;
      SLen_V    : U64;
      Int_C     : Natural;
      SLen      : Natural;
      Data_S    : Positive;
      St        : Status_Code;
   begin
      Decoded_Len := 0;
      Field_Valid := False;
      Consumed    := 0;
      Status      := Invalid_Header;

      Decode_Prefixed_Int (Buf, Offset, Last, N_Bits, SLen_V, Int_C, St);
      if St /= Ok or else SLen_V > U64 (Last - Offset + 1 - Int_C) then
         return;
      end if;
      SLen := Natural (SLen_V);

      if SLen = 0 then
         Decoded_Len := 0;
         Field_Valid := True;
         Consumed    := Int_C;
         Status      := Ok;
         return;
      end if;

      Data_S := Offset + Int_C;
      if Is_Huff then
         declare
            Acc       : U32     := 0;
            Bits      : Natural := 0;
            W_Len     : Natural := 0;
            First_Sym : Byte    := 0;
            Last_Sym  : Byte    := 0;
            Bad_Char  : Boolean := False;
            B         : Byte;
            Bit       : U32;
            First_C   : U32;
            Cnt       : Natural;
            Diff      : U32;
            Idx       : Natural;
            Sym       : Byte;
         begin
            for I in Data_S .. Data_S + SLen - 1 loop
               pragma Loop_Invariant (W_Len <= Max_Field_Section_Size + 1);
               pragma Loop_Invariant (Bits <= 30);
               B := Buf (I);
               for Bit_Idx in reverse 0 .. 7 loop
                  pragma Loop_Invariant (W_Len <= Max_Field_Section_Size + 1);
                  pragma Loop_Invariant (Bits <= 30);
                  if Bits = 30 then
                     return;
                  end if;
                  Bit  := U32 (Shift_Right (Unsigned_8 (B), Bit_Idx) and 1);
                  Acc  := (Acc * 2) or Bit;
                  Bits := Bits + 1;
                  if Bits >= 5 then
                     Cnt := Len_Count (Bits);
                     if Cnt > 0 then
                        First_C := Len_First_Code (Bits);
                        if Acc >= First_C and then Acc - First_C < U32 (Cnt) then
                           Diff := Acc - First_C;
                           Idx  := Len_Base_Idx (Bits) + Natural (Diff);
                           if Idx > 255 then
                              return;
                           end if;
                           Sym := Sym_Order (Idx);
                           if W_Len = 0 then
                              First_Sym := Sym;
                           end if;
                           Last_Sym := Sym;
                           if Sym /= 16#09# and then (Sym < 16#20# or else Sym = 16#7F#) then
                              Bad_Char := True;
                           end if;
                           if W_Len <= Max_Field_Section_Size then
                              W_Len := W_Len + 1;
                           end if;
                           Acc  := 0;
                           Bits := 0;
                        end if;
                     end if;
                  end if;
               end loop;
            end loop;

            if Bits > 7 then
               return;
            end if;
            if Bits > 0 then
               declare
                  Pad_Mask : constant U32 := U32 (Shift_Left (Unsigned_32 (1), Bits) - 1);
               begin
                  if Acc /= Pad_Mask then
                     return;
                  end if;
               end;
            end if;

            Decoded_Len := W_Len;
            Field_Valid :=
              (W_Len = 0)
              or else (not Bad_Char
                       and then First_Sym /= 16#20#
                       and then First_Sym /= 16#09#
                       and then Last_Sym /= 16#20#
                       and then Last_Sym /= 16#09#);
            Consumed    := Int_C + SLen;
            Status      := Ok;
         end;
      else
         declare
            Bad_Char  : Boolean := False;
            First_Sym : constant Byte := Buf (Data_S);
            Last_Sym  : constant Byte := Buf (Data_S + SLen - 1);
         begin
            for I in Data_S .. Data_S + SLen - 1 loop
               if Buf (I) /= 16#09#
                 and then (Buf (I) < 16#20# or else Buf (I) = 16#7F#)
               then
                  Bad_Char := True;
               end if;
            end loop;
            Decoded_Len := Natural'Min (SLen, Max_Field_Section_Size + 1);
            Field_Valid :=
              not Bad_Char
              and then First_Sym /= 16#20#
              and then First_Sym /= 16#09#
              and then Last_Sym /= 16#20#
              and then Last_Sym /= 16#09#;
            Consumed    := Int_C + SLen;
            Status      := Ok;
         end;
      end if;
   end Validate_QPACK_String;

   procedure Skip_QPACK_String
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      N_Bits   : Prefix_Bits;
      Huff_Bit : Byte;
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
                Consumed = 0)
   is
      D_Len   : Natural;
      F_Valid : Boolean;
   begin
      Validate_QPACK_String
        (Buf, Offset, Last, N_Bits, Huff_Bit, D_Len, F_Valid, Consumed, Status);
      if D_Len > Max_Field_Section_Size + 1 or else (F_Valid and then Status /= Ok) then
         Status := Invalid_Header;
      end if;
   end Skip_QPACK_String;

   procedure Decode_String
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      N_Bits   : Prefix_Bits;
      Huff_Bit : Byte;
      Out_Buf  : out Byte_Array;
      Out_Len  : out Natural;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Offset >= Buf'First
       and then Last <= Buf'Last
       and then Offset <= Last
       and then Last < Positive'Last
       and then Out_Buf'Length > 0
       and then Out_Buf'Last < Positive'Last,
     Post => (if Status = Ok then
                Out_Len <= Out_Buf'Length
                and then Consumed >= 1
                and then Consumed <= Last - Offset + 1
              else
                Out_Len = 0 and then Consumed = 0)
   is
      Is_Huff : constant Boolean := (Buf (Offset) and Huff_Bit) /= 0;
      SLen_V  : U64;
      Int_C   : Natural;
      SLen    : Natural;
      Data_S  : Positive;
      Dec_Len : Natural;
      St      : Status_Code;
   begin
      Out_Buf  := [others => 0];
      Out_Len  := 0;
      Consumed := 0;
      Status   := Invalid_Header;

      Decode_Prefixed_Int (Buf, Offset, Last, N_Bits, SLen_V, Int_C, St);
      if St /= Ok or else SLen_V > U64 (Last - Offset + 1 - Int_C) then
         return;
      end if;
      SLen := Natural (SLen_V);

      if SLen = 0 then
         Out_Len  := 0;
         Consumed := Int_C;
         Status   := Ok;
         return;
      end if;

      Data_S := Offset + Int_C;
      if Is_Huff then
         Decode_Huffman (Buf (Data_S .. Data_S + SLen - 1), Out_Buf, Dec_Len, St);
         if St /= Ok then
            --  If value exceeds output cap, truncate gracefully for non-critical headers?
            --  For RFC strictness, fail on invalid Huffman, propagate Buffer_Too_Small.
            Status := St;
            return;
         end if;
         Out_Len  := Dec_Len;
         Consumed := Int_C + SLen;
         Status   := Ok;
      else
         if SLen > Out_Buf'Length then
            Status := Buffer_Too_Small;
            return;
         end if;
         for I in 1 .. SLen loop
            pragma Loop_Invariant (SLen <= Out_Buf'Length);
            Out_Buf (Out_Buf'First + I - 1) := Buf (Data_S + I - 1);
         end loop;
         Out_Len  := SLen;
         Consumed := Int_C + SLen;
         Status   := Ok;
      end if;
   end Decode_String;

   function Is_Lower_Token_Char (B : Byte) return Boolean is
     (B in Character'Pos ('a') .. Character'Pos ('z')
      or else B in Character'Pos ('0') .. Character'Pos ('9')
      or else B = Character'Pos ('!')
      or else B = Character'Pos ('#')
      or else B = Character'Pos ('$')
      or else B = Character'Pos ('%')
      or else B = Character'Pos ('&')
      or else B = Character'Pos (''')
      or else B = Character'Pos ('*')
      or else B = Character'Pos ('+')
      or else B = Character'Pos ('-')
      or else B = Character'Pos ('.')
      or else B = Character'Pos ('^')
      or else B = Character'Pos ('_')
      or else B = Character'Pos ('`')
      or else B = Character'Pos ('|')
      or else B = Character'Pos ('~'));

   function Is_HTTP_Token_Char (B : Byte) return Boolean is
     (Is_Lower_Token_Char (B)
      or else B in Character'Pos ('A') .. Character'Pos ('Z'));

   function Is_Scheme_First_Char (B : Byte) return Boolean is
     (B in Character'Pos ('a') .. Character'Pos ('z')
      or else B in Character'Pos ('A') .. Character'Pos ('Z'));

   function Is_Scheme_Rest_Char (B : Byte) return Boolean is
     (Is_Scheme_First_Char (B)
      or else B in Character'Pos ('0') .. Character'Pos ('9')
      or else B = Character'Pos ('+')
      or else B = Character'Pos ('-')
      or else B = Character'Pos ('.'));

   function Is_Hex_Digit (B : Byte) return Boolean is
     (B in Character'Pos ('0') .. Character'Pos ('9')
      or else B in Character'Pos ('a') .. Character'Pos ('f')
      or else B in Character'Pos ('A') .. Character'Pos ('F'));

   function Is_Reg_Name_Non_Pct (B : Byte) return Boolean is
     (B in Character'Pos ('a') .. Character'Pos ('z')
      or else B in Character'Pos ('A') .. Character'Pos ('Z')
      or else B in Character'Pos ('0') .. Character'Pos ('9')
      or else B = Character'Pos ('-')
      or else B = Character'Pos ('.')
      or else B = Character'Pos ('_')
      or else B = Character'Pos ('~')
      or else B = Character'Pos ('!')
      or else B = Character'Pos ('$')
      or else B = Character'Pos ('&')
      or else B = Character'Pos (''')
      or else B = Character'Pos ('(')
      or else B = Character'Pos (')')
      or else B = Character'Pos ('*')
      or else B = Character'Pos ('+')
      or else B = Character'Pos (',')
      or else B = Character'Pos (';')
      or else B = Character'Pos ('='));

   function To_Lower_ASCII (B : Byte) return Byte is
     (if B in Character'Pos ('A') .. Character'Pos ('Z') then B + 32 else B);

   function Authority_Equals_Host
     (Auth     : Byte_Array;
      Auth_Len : Natural;
      Host     : Byte_Array;
      Host_Len : Natural) return Boolean
   is
     (Auth_Len = Host_Len
      and then (for all I in 1 .. Auth_Len =>
                  To_Lower_ASCII (Auth (I)) = To_Lower_ASCII (Host (I))));

   function Is_Valid_Port_Slice
     (Buf        : Byte_Array;
      Port_Start : Positive;
      Port_End   : Natural) return Boolean
   with
     Pre => Buf'First = 1 and then Port_End <= Buf'Length
   is
      Acc : Natural := 0;
      Dig : Natural;
   begin
      if Port_Start > Port_End then
         return False;
      end if;
      for K in Port_Start .. Port_End loop
         pragma Loop_Invariant (Acc <= 65_535);
         if Buf (K) not in Character'Pos ('0') .. Character'Pos ('9') then
            return False;
         end if;
         Dig := Natural (Buf (K) - Character'Pos ('0'));
         if Acc > (65_535 - Dig) / 10 then
            return False;
         end if;
         Acc := Acc * 10 + Dig;
      end loop;
      return True;
   end Is_Valid_Port_Slice;

   function Is_Valid_Field_Slice (Buf : Byte_Array; Len : Natural) return Boolean
   with Pre => Buf'First = 1 and then Len <= Buf'Length
   is
   begin
      if Len = 0 then
         return True;
      end if;
      if Buf (1) = 16#20#
        or else Buf (1) = 16#09#
        or else Buf (Len) = 16#20#
        or else Buf (Len) = 16#09#
      then
         return False;
      end if;
      for K in 1 .. Len loop
         if Buf (K) /= 16#09# and then (Buf (K) < 16#20# or else Buf (K) = 16#7F#) then
            return False;
         end if;
      end loop;
      return True;
   end Is_Valid_Field_Slice;

   function Is_Valid_IPv4_Slice
     (Buf       : Byte_Array;
      Start_Pos : Positive;
      End_Pos   : Natural) return Boolean
   with
     Pre => Buf'First = 1
       and then End_Pos <= Buf'Length
       and then Start_Pos <= End_Pos
   is
      Dots      : Natural := 0;
      Oct_Len   : Natural := 0;
      Oct_Val   : Natural := 0;
      Lead_Zero : Boolean := False;
      Dig       : Natural;
      New_Val   : Natural;
   begin
      if End_Pos - Start_Pos < 6 or else End_Pos - Start_Pos > 14 then
         return False;
      end if;

      for K in Start_Pos .. End_Pos loop
         pragma Loop_Invariant (Dots <= 3 and then Oct_Len <= 3 and then Oct_Val <= 255);
         if Buf (K) = Character'Pos ('.') then
            if Oct_Len = 0 or else Dots = 3 then
               return False;
            end if;
            Dots      := Dots + 1;
            Oct_Len   := 0;
            Oct_Val   := 0;
            Lead_Zero := False;
         elsif Buf (K) in Character'Pos ('0') .. Character'Pos ('9') then
            if Oct_Len = 3 or else Lead_Zero then
               return False;
            end if;
            Dig     := Natural (Buf (K) - Character'Pos ('0'));
            New_Val := Oct_Val * 10 + Dig;
            if New_Val > 255 then
               return False;
            end if;
            if Oct_Len = 0 and then Dig = 0 then
               Lead_Zero := True;
            end if;
            Oct_Len := Oct_Len + 1;
            Oct_Val := New_Val;
         else
            return False;
         end if;
      end loop;

      return Dots = 3 and then Oct_Len >= 1;
   end Is_Valid_IPv4_Slice;

   --  RFC 3986 §3.2.2 strict IPv6address validator:
   --    * 1..4 hex digits per h16 group
   --    * Exact 8 x 16-bit groups without "::", or 0..7 explicit groups with
   --      at most one "::" zero-run compression (no ":::", leading ":", or trailing ":")
   --    * Optional trailing embedded IPv4 ls32 (counts as two 16-bit groups:
   --      6 prior h16 groups without "::", or 0..5 prior h16 groups with "::")
   function Is_Valid_IPv6_Slice
     (Buf       : Byte_Array;
      Start_Pos : Positive;
      End_Pos   : Natural) return Boolean
   with
     Pre => Buf'First = 1
       and then End_Pos <= Buf'Length
       and then Buf'Last < Positive'Last
   is
      Has_Ellipsis : Boolean := False;
      Groups       : Natural := 0;
      P            : Positive;
      Seg_End      : Positive;
      Has_Dot      : Boolean;
   begin
      if Start_Pos >= End_Pos then
         return False;
      end if;

      if Buf (Start_Pos) = Character'Pos (':') then
         if Buf (Start_Pos + 1) /= Character'Pos (':') then
            return False;
         end if;
         Has_Ellipsis := True;
         if Start_Pos + 1 = End_Pos then
            return True;
         end if;
         P := Start_Pos + 2;
         if Buf (P) = Character'Pos (':') then
            return False;
         end if;
      else
         P := Start_Pos;
      end if;

      while P <= End_Pos loop
         pragma Loop_Invariant (P in Start_Pos .. End_Pos and then Groups <= 8);
         pragma Loop_Variant (Increases => P);

         if Buf (P) = Character'Pos (':') or else Groups >= 8 then
            return False;
         end if;

         Seg_End := P;
         Has_Dot := (Buf (P) = Character'Pos ('.'));
         while Seg_End < End_Pos and then Buf (Seg_End + 1) /= Character'Pos (':') loop
            pragma Loop_Invariant (Seg_End in P .. End_Pos - 1);
            pragma Loop_Variant (Increases => Seg_End);
            if Buf (Seg_End + 1) = Character'Pos ('.') then
               Has_Dot := True;
            end if;
            Seg_End := Seg_End + 1;
         end loop;

         if Has_Dot then
            if Seg_End /= End_Pos then
               return False;
            end if;
            if Has_Ellipsis then
               if Groups > 5 then
                  return False;
               end if;
            else
               if Groups /= 6 then
                  return False;
               end if;
            end if;
            return Is_Valid_IPv4_Slice (Buf, P, Seg_End);
         end if;

         if Seg_End - P >= 4 then
            return False;
         end if;
         for K in P .. Seg_End loop
            if not Is_Hex_Digit (Buf (K)) then
               return False;
            end if;
         end loop;
         Groups := Groups + 1;

         exit when Seg_End = End_Pos;

         --  Buf (Seg_End + 1) = ':'
         if Seg_End + 1 = End_Pos then
            return False;
         end if;

         if Buf (Seg_End + 2) = Character'Pos (':') then
            if Has_Ellipsis then
               return False;
            end if;
            Has_Ellipsis := True;
            exit when Seg_End + 2 = End_Pos;
            P := Seg_End + 3;
            if Buf (P) = Character'Pos (':') then
               return False;
            end if;
         else
            P := Seg_End + 2;
         end if;
      end loop;

      if Has_Ellipsis then
         return Groups <= 7;
      else
         return Groups = 8;
      end if;
   end Is_Valid_IPv6_Slice;

   function Is_Valid_Authority_Value (Buf : Byte_Array; Len : Natural) return Boolean is
   begin
      if Len = 0 or else not Is_Valid_Field_Slice (Buf, Len) then
         return False;
      end if;

      for K in 1 .. Len loop
         if Buf (K) = Character'Pos ('@')
           or else Buf (K) = Character'Pos ('/')
           or else Buf (K) = Character'Pos ('\')
           or else Buf (K) = Character'Pos ('?')
           or else Buf (K) = Character'Pos ('#')
           or else Buf (K) <= 16#20#
           or else Buf (K) >= 16#7F#
         then
            return False;
         end if;
      end loop;

      if Buf (1) = Character'Pos ('[') then
         declare
            Close_Pos : Natural := 0;
         begin
            for K in 2 .. Len loop
               pragma Loop_Invariant (Close_Pos <= K - 1);
               if Buf (K) = Character'Pos ('[') then
                  return False;
               elsif Buf (K) = Character'Pos (']') then
                  if Close_Pos /= 0 then
                     return False;
                  end if;
                  Close_Pos := K;
               end if;
            end loop;

            if Close_Pos < 4 then
               return False;
            end if;

            if Buf (2) = Character'Pos ('v') or else Buf (2) = Character'Pos ('V') then
               declare
                  Dot_Pos : Natural := 0;
               begin
                  for K in 3 .. Close_Pos - 1 loop
                     pragma Loop_Invariant (Dot_Pos <= K - 1);
                     if Buf (K) = Character'Pos ('.') and then Dot_Pos = 0 then
                        Dot_Pos := K;
                     elsif Dot_Pos = 0 then
                        if not Is_Hex_Digit (Buf (K)) then
                           return False;
                        end if;
                     else
                        if Buf (K) /= Character'Pos (':')
                          and then not Is_Reg_Name_Non_Pct (Buf (K))
                        then
                           return False;
                        end if;
                     end if;
                  end loop;
                  if Dot_Pos < 4 or else Dot_Pos >= Close_Pos - 1 then
                     return False;
                  end if;
               end;
            else
               if not Is_Valid_IPv6_Slice (Buf, 2, Close_Pos - 1) then
                  return False;
               end if;
            end if;

            if Close_Pos = Len then
               return True;
            end if;
            if Buf (Close_Pos + 1) /= Character'Pos (':') then
               return False;
            end if;
            if Close_Pos + 1 >= Len then
               return False;
            end if;
            return Is_Valid_Port_Slice (Buf, Close_Pos + 2, Len);
         end;
      else
         declare
            Colon_Pos : Natural := 0;
            Host_End  : Positive;
         begin
            for K in 1 .. Len loop
               pragma Loop_Invariant (Colon_Pos <= K - 1);
               if Buf (K) = Character'Pos ('[') or else Buf (K) = Character'Pos (']') then
                  return False;
               elsif Buf (K) = Character'Pos (':') then
                  if Colon_Pos /= 0 then
                     return False;
                  end if;
                  Colon_Pos := K;
               end if;
            end loop;

            if Colon_Pos = 0 then
               Host_End := Len;
            else
               if Colon_Pos = 1 or else Colon_Pos = Len then
                  return False;
               end if;
               if not Is_Valid_Port_Slice (Buf, Colon_Pos + 1, Len) then
                  return False;
               end if;
               Host_End := Colon_Pos - 1;
            end if;

            for K in 1 .. Host_End loop
               pragma Loop_Invariant (Host_End <= Len);
               if Buf (K) = Character'Pos ('%') then
                  if Host_End < 3
                    or else K > Host_End - 2
                    or else not Is_Hex_Digit (Buf (K + 1))
                    or else not Is_Hex_Digit (Buf (K + 2))
                  then
                     return False;
                  end if;
               elsif not Is_Reg_Name_Non_Pct (Buf (K)) then
                  return False;
               end if;
            end loop;

            return True;
         end;
      end if;
   end Is_Valid_Authority_Value;

   procedure Record_Header
     (Res   : in out Decoded_Headers;
      Name  : Header_Name_Buf;
      N_Len : Header_Name_Len;
      Val   : Header_Val_Buf;
      V_Len : Header_Val_Len)
   is
   begin
      if N_Len = 0 or else not Is_Valid_Field_Slice (Val, V_Len) then
         Res.Semantic_Error := True;
         return;
      end if;

      if Res.Count < Max_Header_Count then
         Res.Count := Res.Count + 1;
         Res.Fields (Res.Count) :=
           (Name => Name, Name_Len => N_Len, Value => Val, Value_Len => V_Len);
      end if;

      if Name (1) = Character'Pos (':') then
         if Res.Saw_Regular or else N_Len < 2 then
            Res.Semantic_Error := True;
            return;
         end if;
         for K in 2 .. N_Len loop
            if not Is_Lower_Token_Char (Name (K)) then
               Res.Semantic_Error := True;
               return;
            end if;
         end loop;

         if Bytes_Equal_Str (Name, N_Len, ":method") then
            if Res.Has_Method or else V_Len = 0 or else V_Len > Max_Header_Name_Len then
               Res.Semantic_Error := True;
               return;
            end if;
            for K in 1 .. V_Len loop
               if not Is_HTTP_Token_Char (Val (K)) then
                  Res.Semantic_Error := True;
                  return;
               end if;
            end loop;
            Res.Has_Method := True;
            Res.Method     := [others => 0];
            Res.Method_Len := V_Len;
            for I in 1 .. Res.Method_Len loop
               Res.Method (I) := Val (I);
            end loop;
         elsif Bytes_Equal_Str (Name, N_Len, ":path") then
            if Res.Has_Path or else V_Len = 0 then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Path := True;
            Res.Path     := Val;
            Res.Path_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, ":scheme") then
            if Res.Has_Scheme
              or else V_Len = 0
              or else V_Len > Max_Header_Name_Len
              or else not Is_Scheme_First_Char (Val (1))
            then
               Res.Semantic_Error := True;
               return;
            end if;
            for K in 2 .. V_Len loop
               if not Is_Scheme_Rest_Char (Val (K)) then
                  Res.Semantic_Error := True;
                  return;
               end if;
            end loop;
            Res.Has_Scheme := True;
            Res.Scheme     := [others => 0];
            Res.Scheme_Len := V_Len;
            for I in 1 .. Res.Scheme_Len loop
               Res.Scheme (I) := Val (I);
            end loop;
         elsif Bytes_Equal_Str (Name, N_Len, ":authority") then
            if Res.Has_Authority
              or else V_Len = 0
              or else not Is_Valid_Authority_Value (Val, V_Len)
            then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Authority := True;
            Res.Authority     := Val;
            Res.Authority_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, ":protocol") then
            if Res.Has_Protocol or else V_Len = 0 then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Protocol := True;
         elsif Bytes_Equal_Str (Name, N_Len, ":status") then
            if Res.Has_Status
              or else V_Len /= 3
              or else Val (1) not in Character'Pos ('1') .. Character'Pos ('5')
              or else Val (2) not in Character'Pos ('0') .. Character'Pos ('9')
              or else Val (3) not in Character'Pos ('0') .. Character'Pos ('9')
            then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Status  := True;
            Res.Status_Code :=
              U16 (Val (1) - Character'Pos ('0')) * 100
              + U16 (Val (2) - Character'Pos ('0')) * 10
              + U16 (Val (3) - Character'Pos ('0'));
         else
            Res.Semantic_Error := True;
         end if;
      else
         Res.Saw_Regular := True;
         for K in 1 .. N_Len loop
            if not Is_Lower_Token_Char (Name (K)) then
               Res.Semantic_Error := True;
               return;
            end if;
         end loop;

         if Bytes_Equal_Str (Name, N_Len, "connection")
           or else Bytes_Equal_Str (Name, N_Len, "keep-alive")
           or else Bytes_Equal_Str (Name, N_Len, "proxy-connection")
           or else Bytes_Equal_Str (Name, N_Len, "transfer-encoding")
           or else Bytes_Equal_Str (Name, N_Len, "upgrade")
         then
            Res.Semantic_Error := True;
            return;
         elsif Bytes_Equal_Str (Name, N_Len, "te") then
            if not Bytes_Equal_Str (Val, V_Len, "trailers") then
               Res.Semantic_Error := True;
               return;
            end if;
         elsif Bytes_Equal_Str (Name, N_Len, "content-length") then
            if V_Len = 0 or else V_Len > 20 then
               Res.Semantic_Error := True;
               return;
            end if;
            declare
               Acc : U64 := 0;
               Dig : U64;
            begin
               for K in 1 .. V_Len loop
                  pragma Loop_Invariant (Acc <= 16#3FFF_FFFF_FFFF_FFFF#);
                  if Val (K) not in Character'Pos ('0') .. Character'Pos ('9') then
                     Res.Semantic_Error := True;
                     return;
                  end if;
                  Dig := U64 (Val (K) - Character'Pos ('0'));
                  if Acc > (16#3FFF_FFFF_FFFF_FFFF# - Dig) / 10 then
                     Res.Semantic_Error := True;
                     return;
                  end if;
                  Acc := Acc * 10 + Dig;
               end loop;
               if Res.Has_Content_Length then
                  if Res.Content_Length /= Acc then
                     Res.Semantic_Error := True;
                     return;
                  end if;
               else
                  Res.Has_Content_Length := True;
                  Res.Content_Length     := Acc;
               end if;
            end;
         elsif Bytes_Equal_Str (Name, N_Len, "host") then
            if Res.Has_Host
              or else V_Len = 0
              or else not Is_Valid_Authority_Value (Val, V_Len)
              or else (Res.Has_Authority
                       and then not Authority_Equals_Host
                         (Res.Authority, Res.Authority_Len, Val, V_Len))
            then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Host := True;
            Res.Host     := Val;
            Res.Host_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, "priority") then
            Res.Has_Priority := True;
            Res.Priority     := [others => 0];
            Res.Priority_Len := Natural'Min (V_Len, Max_Header_Name_Len);
            for I in 1 .. Res.Priority_Len loop
               Res.Priority (I) := Val (I);
            end loop;
         end if;
      end if;
   end Record_Header;

   function Is_Critical_Summary_Name
     (Name  : Header_Name_Buf;
      N_Len : Header_Name_Len) return Boolean
   is
     (N_Len > 0
      and then (Name (1) = Character'Pos (':')
                or else Bytes_Equal_Str (Name, N_Len, "content-length")
                or else Bytes_Equal_Str (Name, N_Len, "te")
                or else Bytes_Equal_Str (Name, N_Len, "host")
                or else Bytes_Equal_Str (Name, N_Len, "priority")));

   procedure Record_Regular_Name_And_Flag
     (Res         : in out Request_Header_Summary;
      Name        : Header_Name_Buf;
      N_Len       : Header_Name_Len;
      Field_Valid : Boolean)
   is
   begin
      if N_Len = 0 or else Name (1) = Character'Pos (':') or else not Field_Valid then
         Res.Semantic_Error := True;
         return;
      end if;
      Res.Saw_Regular := True;
      for K in 1 .. N_Len loop
         if not Is_Lower_Token_Char (Name (K)) then
            Res.Semantic_Error := True;
            return;
         end if;
      end loop;
      if Bytes_Equal_Str (Name, N_Len, "connection")
        or else Bytes_Equal_Str (Name, N_Len, "keep-alive")
        or else Bytes_Equal_Str (Name, N_Len, "proxy-connection")
        or else Bytes_Equal_Str (Name, N_Len, "transfer-encoding")
        or else Bytes_Equal_Str (Name, N_Len, "upgrade")
      then
         Res.Semantic_Error := True;
      end if;
   end Record_Regular_Name_And_Flag;

   procedure Decode_Field_Section
     (Buf     : Byte_Array;
      Result  : out Decoded_Headers;
      Status  : out Status_Code)
   is
      Pos           : Positive;
      RIC           : U64;
      Delta_B       : U64;
      C             : Natural;
      St            : Status_Code;
      B             : Byte;
      Idx_V         : U64;
      H_Name        : Header_Name_Buf := [others => 0];
      H_NLen        : Header_Name_Len := 0;
      H_Val         : Header_Val_Buf;
      H_VLen        : Header_Val_Len;
      Val_C         : Natural;
      Section_Bytes : Natural := 0;
      Too_Large     : Boolean := False;
   begin
      Result := Empty_Decoded_Headers;
      Status := Invalid_Header;

      if Buf'Length < 2 then
         return;
      end if;

      Pos := Buf'First;
      --  1. Required Insert Count (8-bit prefix integer): must be 0 in static-only profile
      Decode_Prefixed_Int (Buf, Pos, Buf'Last, 8, RIC, C, St);
      if St /= Ok or else RIC /= 0 or else C > Buf'Last - Pos then
         return;
      end if;
      Pos := Pos + C;

      --  2. Sign + Delta Base (7-bit prefix integer): must be 0
      Decode_Prefixed_Int (Buf, Pos, Buf'Last, 7, Delta_B, C, St);
      if St /= Ok or else Delta_B /= 0 then
         return;
      end if;
      if C > Buf'Last - Pos then
         --  Empty header block (valid prefix only)
         Status := Ok;
         return;
      end if;
      Pos := Pos + C;

      while Pos <= Buf'Last loop
         pragma Loop_Invariant
           (Pos >= Buf'First
            and then Pos <= Buf'Last
            and then Section_Bytes <= Max_Field_Section_Size);
         pragma Loop_Variant (Increases => Pos);

         B := Buf (Pos);
         if (B and 16#80#) /= 0 then
            --  Indexed Field Line: 1 T [6-bit index]; T=1 => Static Table
            if (B and 16#40#) = 0 then
               Result := Empty_Decoded_Headers;
               return;
            end if;
            Decode_Prefixed_Int (Buf, Pos, Buf'Last, 6, Idx_V, C, St);
            if St /= Ok or else Idx_V >= U64 (Static_Table_Size) then
               Result := Empty_Decoded_Headers;
               return;
            end if;
            Lookup_Static (Static_Index (Idx_V), H_Name, H_NLen, H_Val, H_VLen);
            if not Too_Large then
               if H_NLen + H_VLen + 32 > Max_Field_Section_Size - Section_Bytes
                 or else Result.Count = Max_Header_Count
               then
                  Too_Large := True;
               else
                  Section_Bytes := Section_Bytes + H_NLen + H_VLen + 32;
                  Record_Header (Result, H_Name, H_NLen, H_Val, H_VLen);
               end if;
            end if;
            exit when C > Buf'Last - Pos;
            Pos := Pos + C;

         elsif (B and 16#C0#) = 16#40# then
            --  Literal Field Line With Name Reference: 0 1 N T [4-bit index]; T=1 => Static
            if (B and 16#10#) = 0 then
               Result := Empty_Decoded_Headers;
               return;
            end if;
            Decode_Prefixed_Int (Buf, Pos, Buf'Last, 4, Idx_V, C, St);
            if St /= Ok or else Idx_V >= U64 (Static_Table_Size) or else C > Buf'Last - Pos then
               Result := Empty_Decoded_Headers;
               return;
            end if;
            Copy_Str_To_Name (Static_Name_Of (Static_Index (Idx_V)), H_Name, H_NLen);
            Pos := Pos + C;
            if not Too_Large then
               Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, H_Val, H_VLen, Val_C, St);
               if St = Ok then
                  if H_NLen + H_VLen + 32 > Max_Field_Section_Size - Section_Bytes
                    or else Result.Count = Max_Header_Count
                  then
                     Too_Large := True;
                  else
                     Section_Bytes := Section_Bytes + H_NLen + H_VLen + 32;
                     Record_Header (Result, H_Name, H_NLen, H_Val, H_VLen);
                  end if;
               elsif St = Buffer_Too_Small then
                  Too_Large := True;
                  Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
                  if St /= Ok then
                     Result := Empty_Decoded_Headers;
                     return;
                  end if;
               else
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            else
               Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
               if St /= Ok then
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;

         elsif (B and 16#E0#) = 16#20# then
            --  Literal Field Line With Literal Name: 0 0 1 N H [3-bit name len]
            if not Too_Large then
               Decode_String (Buf, Pos, Buf'Last, 3, 16#08#, H_Name, H_NLen, C, St);
               if St = Buffer_Too_Small then
                  Too_Large := True;
                  Skip_QPACK_String (Buf, Pos, Buf'Last, 3, 16#08#, C, St);
                  if St /= Ok or else C > Buf'Last - Pos then
                     Result := Empty_Decoded_Headers;
                     return;
                  end if;
               elsif St /= Ok or else C > Buf'Last - Pos then
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            else
               Skip_QPACK_String (Buf, Pos, Buf'Last, 3, 16#08#, C, St);
               if St /= Ok or else C > Buf'Last - Pos then
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            end if;
            Pos := Pos + C;

            if not Too_Large then
               Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, H_Val, H_VLen, Val_C, St);
               if St = Ok then
                  if H_NLen + H_VLen + 32 > Max_Field_Section_Size - Section_Bytes
                    or else Result.Count = Max_Header_Count
                  then
                     Too_Large := True;
                  else
                     Section_Bytes := Section_Bytes + H_NLen + H_VLen + 32;
                     Record_Header (Result, H_Name, H_NLen, H_Val, H_VLen);
                  end if;
               elsif St = Buffer_Too_Small then
                  Too_Large := True;
                  Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
                  if St /= Ok then
                     Result := Empty_Decoded_Headers;
                     return;
                  end if;
               else
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            else
               Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
               if St /= Ok then
                  Result := Empty_Decoded_Headers;
                  return;
               end if;
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;
         else
            --  Dynamic post-base representations (0001xxxx / 0000xxxx) unsupported when RIC=0
            Result := Empty_Decoded_Headers;
            return;
         end if;
      end loop;

      if Too_Large then
         Result := Empty_Decoded_Headers;
         Status := Buffer_Too_Small;
         return;
      end if;

      Status := Ok;
   end Decode_Field_Section;

   procedure Record_Summary_Header
     (Res   : in out Request_Header_Summary;
      Name  : Header_Name_Buf;
      N_Len : Header_Name_Len;
      Val   : Summary_Val_Buf;
      V_Len : Summary_Val_Len)
   is
   begin
      if N_Len = 0 or else not Is_Valid_Field_Slice (Val, V_Len) then
         Res.Semantic_Error := True;
         return;
      end if;

      if Name (1) = Character'Pos (':') then
         if Res.Saw_Regular or else N_Len < 2 then
            Res.Semantic_Error := True;
            return;
         end if;
         for K in 2 .. N_Len loop
            if not Is_Lower_Token_Char (Name (K)) then
               Res.Semantic_Error := True;
               return;
            end if;
         end loop;

         if Bytes_Equal_Str (Name, N_Len, ":method") then
            if Res.Has_Method or else V_Len = 0 or else V_Len > Max_Header_Name_Len then
               Res.Semantic_Error := True;
               return;
            end if;
            for K in 1 .. V_Len loop
               if not Is_HTTP_Token_Char (Val (K)) then
                  Res.Semantic_Error := True;
                  return;
               end if;
            end loop;
            Res.Has_Method := True;
            Res.Method_Len := V_Len;
            for I in 1 .. Res.Method_Len loop
               Res.Method (I) := Val (I);
            end loop;
         elsif Bytes_Equal_Str (Name, N_Len, ":path") then
            if Res.Has_Path or else V_Len = 0 then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Path := True;
            Res.Path_Len := V_Len;
            for I in 1 .. Res.Path_Len loop
               Res.Path (I) := Val (I);
            end loop;
         elsif Bytes_Equal_Str (Name, N_Len, ":scheme") then
            if Res.Has_Scheme
              or else V_Len = 0
              or else V_Len > Max_Header_Name_Len
              or else not Is_Scheme_First_Char (Val (1))
            then
               Res.Semantic_Error := True;
               return;
            end if;
            for K in 2 .. V_Len loop
               if not Is_Scheme_Rest_Char (Val (K)) then
                  Res.Semantic_Error := True;
                  return;
               end if;
            end loop;
            Res.Has_Scheme := True;
            Res.Scheme_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, ":authority") then
            if Res.Has_Authority
              or else V_Len = 0
              or else not Is_Valid_Authority_Value (Val, V_Len)
            then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Authority := True;
            Res.Authority     := Val;
            Res.Authority_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, ":protocol") then
            if Res.Has_Protocol or else V_Len = 0 then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Protocol := True;
         elsif Bytes_Equal_Str (Name, N_Len, ":status") then
            Res.Has_Status     := True;
            Res.Semantic_Error := True;
         else
            Res.Semantic_Error := True;
         end if;
      else
         Res.Saw_Regular := True;
         for K in 1 .. N_Len loop
            if not Is_Lower_Token_Char (Name (K)) then
               Res.Semantic_Error := True;
               return;
            end if;
         end loop;

         if Bytes_Equal_Str (Name, N_Len, "connection")
           or else Bytes_Equal_Str (Name, N_Len, "keep-alive")
           or else Bytes_Equal_Str (Name, N_Len, "proxy-connection")
           or else Bytes_Equal_Str (Name, N_Len, "transfer-encoding")
           or else Bytes_Equal_Str (Name, N_Len, "upgrade")
         then
            Res.Semantic_Error := True;
            return;
         elsif Bytes_Equal_Str (Name, N_Len, "te") then
            if not Bytes_Equal_Str (Val, V_Len, "trailers") then
               Res.Semantic_Error := True;
               return;
            end if;
         elsif Bytes_Equal_Str (Name, N_Len, "content-length") then
            if V_Len = 0 or else V_Len > 20 then
               Res.Semantic_Error := True;
               return;
            end if;
            declare
               Acc : U64 := 0;
               Dig : U64;
            begin
               for K in 1 .. V_Len loop
                  pragma Loop_Invariant (Acc <= 16#3FFF_FFFF_FFFF_FFFF#);
                  if Val (K) not in Character'Pos ('0') .. Character'Pos ('9') then
                     Res.Semantic_Error := True;
                     return;
                  end if;
                  Dig := U64 (Val (K) - Character'Pos ('0'));
                  if Acc > (16#3FFF_FFFF_FFFF_FFFF# - Dig) / 10 then
                     Res.Semantic_Error := True;
                     return;
                  end if;
                  Acc := Acc * 10 + Dig;
               end loop;
               if Res.Has_Content_Length then
                  if Res.Content_Length /= Acc then
                     Res.Semantic_Error := True;
                     return;
                  end if;
               else
                  Res.Has_Content_Length := True;
                  Res.Content_Length     := Acc;
               end if;
            end;
         elsif Bytes_Equal_Str (Name, N_Len, "host") then
            if Res.Has_Host
              or else V_Len = 0
              or else not Is_Valid_Authority_Value (Val, V_Len)
              or else (Res.Has_Authority
                       and then not Authority_Equals_Host
                         (Res.Authority, Res.Authority_Len, Val, V_Len))
            then
               Res.Semantic_Error := True;
               return;
            end if;
            Res.Has_Host := True;
            Res.Host     := Val;
            Res.Host_Len := V_Len;
         elsif Bytes_Equal_Str (Name, N_Len, "priority") then
            Res.Has_Priority := True;
            Res.Priority_Len := Natural'Min (V_Len, Max_Header_Name_Len);
            for I in 1 .. Res.Priority_Len loop
               Res.Priority (I) := Val (I);
            end loop;
         end if;
      end if;
   end Record_Summary_Header;

   procedure Decode_Request_Field_Section_Ex
     (Buf           : Byte_Array;
      Result        : out Request_Header_Summary;
      Path_Too_Long : out Boolean;
      Status        : out Status_Code)
   is
      Pos           : Positive;
      RIC           : U64;
      Delta_B       : U64;
      C             : Natural;
      St            : Status_Code;
      B             : Byte;
      Idx_V         : U64;
      H_Name        : Header_Name_Buf;
      H_NLen        : Header_Name_Len;
      Static_Val    : Header_Val_Buf;
      Static_VLen   : Header_Val_Len;
      S_Val         : Summary_Val_Buf;
      S_VLen        : Summary_Val_Len;
      Val_C         : Natural;
      Dec_Len       : Natural;
      F_Valid       : Boolean;
      Section_Bytes : Natural := 0;
      Too_Large     : Boolean := False;
      URI_Too_Long  : Boolean := False;

      procedure Add_Field_Cost (N_Len : Natural; V_Len : Natural)
      with
        Pre  => Section_Bytes <= Max_Field_Section_Size
          and then N_Len <= Max_Field_Section_Size + 1
          and then V_Len <= Max_Field_Section_Size + 1,
        Post => Section_Bytes <= Max_Field_Section_Size
      is
      begin
         if N_Len > Max_Field_Section_Size
           or else V_Len > Max_Field_Section_Size - N_Len
           or else 32 > Max_Field_Section_Size - (N_Len + V_Len)
           or else N_Len + V_Len + 32 > Max_Field_Section_Size - Section_Bytes
         then
            Too_Large := True;
         else
            Section_Bytes := Section_Bytes + N_Len + V_Len + 32;
         end if;
      end Add_Field_Cost;

      --  Decode one :path value (any QPACK encoding) at Pos.  Values up to Max_Path_Len
      --  are stored byte-exactly; longer well-formed values set URI_Too_Long (-> 414)
      --  instead of being shortened.  Fail = malformed QPACK/Huffman (-> 0x0200).
      procedure Decode_Path_Value (N_Len : Header_Name_Len; Fail : out Boolean)
      with
        Pre  => Pos >= Buf'First
          and then Pos <= Buf'Last
          and then Buf'Last < Positive'Last
          and then Section_Bytes <= Max_Field_Section_Size,
        Post => Section_Bytes <= Max_Field_Section_Size
          and then (if not Fail then Val_C >= 1 and then Val_C <= Buf'Last - Pos + 1)
      is
         P_Val   : Path_Val_Buf;
         P_VLen  : Natural;
         P_St    : Status_Code;
         P_Dec   : Natural;
         P_Valid : Boolean;
      begin
         Fail := False;
         Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, P_Val, P_VLen, Val_C, P_St);
         if P_St = Ok then
            Add_Field_Cost (N_Len, P_VLen);
            if Result.Saw_Regular
              or else Result.Has_Path
              or else P_VLen = 0
              or else not Is_Valid_Field_Slice (P_Val, P_VLen)
            then
               Result.Semantic_Error := True;
            else
               Result.Has_Path := True;
               Result.Path     := P_Val;
               Result.Path_Len := P_VLen;
            end if;
         elsif P_St = Buffer_Too_Small then
            Validate_QPACK_String
              (Buf, Pos, Buf'Last, 7, 16#80#, P_Dec, P_Valid, Val_C, P_St);
            if P_St /= Ok then
               Fail := True;
               return;
            end if;
            Add_Field_Cost (N_Len, P_Dec);
            if Result.Saw_Regular or else Result.Has_Path or else not P_Valid then
               Result.Semantic_Error := True;
            else
               Result.Has_Path := True;
               URI_Too_Long    := True;
            end if;
         else
            Fail := True;
         end if;
      end Decode_Path_Value;

      Path_Fail : Boolean;
   begin
      Result        := (others => <>);
      Path_Too_Long := False;
      Status        := Invalid_Header;

      if Buf'Length < 2 then
         return;
      end if;

      Pos := Buf'First;
      Decode_Prefixed_Int (Buf, Pos, Buf'Last, 8, RIC, C, St);
      if St /= Ok or else RIC /= 0 or else C > Buf'Last - Pos then
         return;
      end if;
      Pos := Pos + C;

      Decode_Prefixed_Int (Buf, Pos, Buf'Last, 7, Delta_B, C, St);
      if St /= Ok or else Delta_B /= 0 then
         return;
      end if;
      if C > Buf'Last - Pos then
         Status := Ok;
         return;
      end if;
      Pos := Pos + C;

      while Pos <= Buf'Last loop
         pragma Loop_Invariant
           (Pos >= Buf'First
            and then Pos <= Buf'Last
            and then Section_Bytes <= Max_Field_Section_Size);
         pragma Loop_Variant (Increases => Pos);

         B := Buf (Pos);
         --  Ultra-fast inline path for common single-byte indexed pseudo-headers:
         --  0xD1 = :method GET (17), 0xD7 = :scheme https (23), 0xD6 = :scheme http (22), 0xC1 = :path / (1)
         if B = 16#D1# then
            Add_Field_Cost (7, 3);
            if Result.Saw_Regular or else Result.Has_Method then
               Result.Semantic_Error := True;
            else
               Result.Has_Method := True;
               Result.Method_Len := 3;
               Result.Method (1) := Character'Pos ('G');
               Result.Method (2) := Character'Pos ('E');
               Result.Method (3) := Character'Pos ('T');
            end if;
            exit when Pos = Buf'Last;
            Pos := Pos + 1;
         elsif B = 16#D7# or else B = 16#D6# then
            Add_Field_Cost (7, (if B = 16#D7# then 5 else 4));
            if Result.Saw_Regular or else Result.Has_Scheme then
               Result.Semantic_Error := True;
            else
               Result.Has_Scheme := True;
               Result.Scheme_Len := (if B = 16#D7# then 5 else 4);
            end if;
            exit when Pos = Buf'Last;
            Pos := Pos + 1;
         elsif B = 16#C1# then
            Add_Field_Cost (5, 1);
            if Result.Saw_Regular or else Result.Has_Path then
               Result.Semantic_Error := True;
            else
               Result.Has_Path := True;
               Result.Path_Len := 1;
               Result.Path (1) := Character'Pos ('/');
            end if;
            exit when Pos = Buf'Last;
            Pos := Pos + 1;
         elsif (B = 16#50# or else B = 16#70#) and then Pos < Buf'Last then
            --  Literal with static name ref 0 (:authority)
            Pos := Pos + 1;
            Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, S_Val, S_VLen, Val_C, St);
            if St = Ok then
               Add_Field_Cost (10, S_VLen);
               if Result.Saw_Regular
                 or else Result.Has_Authority
                 or else S_VLen = 0
                 or else not Is_Valid_Field_Slice (S_Val, S_VLen)
                 or else not Is_Valid_Authority_Value (S_Val, S_VLen)
               then
                  Result.Semantic_Error := True;
               else
                  Result.Has_Authority := True;
                  Result.Authority     := S_Val;
                  Result.Authority_Len := S_VLen;
               end if;
            elsif St = Buffer_Too_Small then
               Too_Large := True;
               Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
               if St /= Ok then
                  return;
               end if;
            else
               return;
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;
         elsif (B = 16#51# or else B = 16#71#) and then Pos < Buf'Last then
            --  Literal with static name ref 1 (:path)
            Pos := Pos + 1;
            Decode_Path_Value (5, Path_Fail);
            if Path_Fail then
               return;
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;
         elsif (B and 16#80#) /= 0 then
            if (B and 16#40#) = 0 then
               return;
            end if;
            Decode_Prefixed_Int (Buf, Pos, Buf'Last, 6, Idx_V, C, St);
            if St /= Ok or else Idx_V >= U64 (Static_Table_Size) then
               return;
            end if;
            Lookup_Static (Static_Index (Idx_V), H_Name, H_NLen, Static_Val, Static_VLen);
            Add_Field_Cost (H_NLen, Static_VLen);
            S_Val  := [others => 0];
            S_VLen := Natural'Min (Static_VLen, Max_Summary_Val_Len);
            for K in 1 .. S_VLen loop
               S_Val (K) := Static_Val (K);
            end loop;
            Record_Summary_Header (Result, H_Name, H_NLen, S_Val, S_VLen);
            exit when C > Buf'Last - Pos;
            Pos := Pos + C;
         elsif (B and 16#C0#) = 16#40# then
            if (B and 16#10#) = 0 then
               return;
            end if;
            Decode_Prefixed_Int (Buf, Pos, Buf'Last, 4, Idx_V, C, St);
            if St /= Ok or else Idx_V >= U64 (Static_Table_Size) or else C > Buf'Last - Pos then
               return;
            end if;
            Copy_Str_To_Name (Static_Name_Of (Static_Index (Idx_V)), H_Name, H_NLen);
            Pos := Pos + C;
            if Bytes_Equal_Str (H_Name, H_NLen, ":path") then
               Decode_Path_Value (H_NLen, Path_Fail);
               if Path_Fail then
                  return;
               end if;
            elsif Is_Critical_Summary_Name (H_Name, H_NLen) then
               Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, S_Val, S_VLen, Val_C, St);
               if St = Ok then
                  Add_Field_Cost (H_NLen, S_VLen);
                  Record_Summary_Header (Result, H_Name, H_NLen, S_Val, S_VLen);
               elsif St = Buffer_Too_Small then
                  Too_Large := True;
                  Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
                  if St /= Ok then
                     return;
                  end if;
               else
                  return;
               end if;
            else
               --  Regular header (e.g., 513B-16KiB session cookie, authorization, user-agent):
               --  validate full QPACK/Huffman stream & RFC 9110 syntax in O(1) space.
               Validate_QPACK_String
                 (Buf, Pos, Buf'Last, 7, 16#80#, Dec_Len, F_Valid, Val_C, St);
               if St /= Ok then
                  return;
               end if;
               Add_Field_Cost (H_NLen, Dec_Len);
               Record_Regular_Name_And_Flag (Result, H_Name, H_NLen, F_Valid);
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;
         elsif (B and 16#E0#) = 16#20# then
            Decode_String (Buf, Pos, Buf'Last, 3, 16#08#, H_Name, H_NLen, C, St);
            if St = Buffer_Too_Small then
               Too_Large := True;
               Skip_QPACK_String (Buf, Pos, Buf'Last, 3, 16#08#, C, St);
               if St /= Ok or else C > Buf'Last - Pos then
                  return;
               end if;
               Pos := Pos + C;
               Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
               if St /= Ok then
                  return;
               end if;
            elsif St /= Ok or else C > Buf'Last - Pos then
               return;
            else
               Pos := Pos + C;
               if Bytes_Equal_Str (H_Name, H_NLen, ":path") then
                  Decode_Path_Value (H_NLen, Path_Fail);
                  if Path_Fail then
                     return;
                  end if;
               elsif Is_Critical_Summary_Name (H_Name, H_NLen) then
                  Decode_String (Buf, Pos, Buf'Last, 7, 16#80#, S_Val, S_VLen, Val_C, St);
                  if St = Ok then
                     Add_Field_Cost (H_NLen, S_VLen);
                     Record_Summary_Header (Result, H_Name, H_NLen, S_Val, S_VLen);
                  elsif St = Buffer_Too_Small then
                     Too_Large := True;
                     Skip_QPACK_String (Buf, Pos, Buf'Last, 7, 16#80#, Val_C, St);
                     if St /= Ok then
                        return;
                     end if;
                  else
                     return;
                  end if;
               else
                  Validate_QPACK_String
                    (Buf, Pos, Buf'Last, 7, 16#80#, Dec_Len, F_Valid, Val_C, St);
                  if St /= Ok then
                     return;
                  end if;
                  Add_Field_Cost (H_NLen, Dec_Len);
                  Record_Regular_Name_And_Flag (Result, H_Name, H_NLen, F_Valid);
               end if;
            end if;
            exit when Val_C > Buf'Last - Pos;
            Pos := Pos + Val_C;
         else
            return;
         end if;
      end loop;

      if Too_Large then
         Result := (others => <>);
         Status := Buffer_Too_Small;
         return;
      end if;

      if URI_Too_Long and then not Result.Semantic_Error then
         Result        := (others => <>);
         Path_Too_Long := True;
         Status        := Buffer_Too_Small;
         return;
      end if;

      Status := Ok;
   end Decode_Request_Field_Section_Ex;

   procedure Decode_Request_Field_Section
     (Buf     : Byte_Array;
      Result  : out Request_Header_Summary;
      Status  : out Status_Code)
   is
      Dummy_PTL : Boolean;
   begin
      Decode_Request_Field_Section_Ex (Buf, Result, Dummy_PTL, Status);
      pragma Unreferenced (Dummy_PTL);
   end Decode_Request_Field_Section;

   procedure Append_Plain_String
     (S       : String;
      N_Bits  : Prefix_Bits;
      Tag     : Byte;
      Buf     : in out Byte_Array;
      Pos     : in out Positive;
      Status  : out Status_Code)
   with
     Pre  => Pos >= Buf'First and then Pos <= Buf'Last and then Buf'Last < Positive'Last
       and then S'Length <= Max_Header_Val_Len,
     Post => (if Status = Ok then Pos >= Pos'Old and then Pos <= Buf'Last + 1)
   is
      W  : Natural;
      St : Status_Code;
   begin
      Status := Buffer_Too_Small;
      if Pos > Buf'Last then
         return;
      end if;
      Encode_Prefixed_Int (U64 (S'Length), N_Bits, Tag, Buf, Pos, W, St);
      if St /= Ok or else W > Buf'Last - Pos + 1 - S'Length then
         return;
      end if;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (Pos + W + S'Length - 1 <= Buf'Last);
         Buf (Pos + W + (I - 1)) := Byte (Character'Pos (S (S'First + (I - 1))));
      end loop;
      Pos    := Pos + W + S'Length;
      Status := Ok;
   end Append_Plain_String;

   procedure Format_Decimal
     (Val : Natural;
      Dst : out String;
      Len : out Natural)
   with
     Pre  => Dst'First = 1 and then Dst'Length >= 12,
     Post => Len >= 1 and then Len <= 10
   is
      Tmp : String (1 .. 10) := [others => '0'];
      N   : Natural          := Val;
      Cnt : Natural          := 0;
   begin
      Dst := [others => ' '];
      if N = 0 then
         Dst (1) := '0';
         Len     := 1;
         return;
      end if;
      while N > 0 loop
         pragma Loop_Invariant (Cnt <= 9);
         pragma Loop_Variant (Decreases => N);
         Cnt := Cnt + 1;
         Tmp (Cnt) := Character'Val (Character'Pos ('0') + (N mod 10));
         N := N / 10;
         exit when Cnt = 10;
      end loop;
      Len := Cnt;
      for I in 1 .. Cnt loop
         pragma Loop_Invariant (Len = Cnt and then Cnt <= 10);
         Dst (I) := Tmp (Cnt - I + 1);
      end loop;
   end Format_Decimal;

   procedure Format_U64_Decimal
     (Val : U64;
      Dst : out String;
      Len : out Natural)
   with
     Pre  => Dst'First = 1 and then Dst'Length >= 20,
     Post => Len >= 1 and then Len <= 20
   is
      Tmp : String (1 .. 20) := [others => '0'];
      N   : U64              := Val;
      Cnt : Natural          := 0;
   begin
      Dst := [others => ' '];
      if N = 0 then
         Dst (1) := '0';
         Len     := 1;
         return;
      end if;
      while N > 0 loop
         pragma Loop_Invariant (Cnt <= 19);
         pragma Loop_Variant (Decreases => N);
         Cnt := Cnt + 1;
         Tmp (Cnt) := Character'Val (Character'Pos ('0') + Natural (N mod 10));
         N := N / 10;
         exit when Cnt = 20;
      end loop;
      Len := Cnt;
      for I in 1 .. Cnt loop
         pragma Loop_Invariant (Len = Cnt and then Cnt <= 20);
         Dst (I) := Tmp (Cnt - I + 1);
      end loop;
   end Format_U64_Decimal;

   procedure Encode_Response_Headers_Ex
     (HTTP_Status        : U16;
      Content_Type       : String;
      Has_Content_Length : Boolean;
      Body_Len           : U64;
      Buf                : out Byte_Array;
      Written            : out Natural;
      Status             : out Status_Code)
   is
      Pos      : Positive;
      W        : Natural;
      St       : Status_Code;
      Len_Str  : String (1 .. 20);
      Len_SLen : Natural;
      Stat_Idx : Static_Index;
      Has_Idx  : Boolean := True;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      Buf (1) := 16#00#;
      Buf (2) := 16#00#;
      Pos     := 3;

      case HTTP_Status is
         when 200    => Stat_Idx := 25;
         when 204    => Stat_Idx := 64;
         when 304    => Stat_Idx := 26;
         when 400    => Stat_Idx := 67;
         when 403    => Stat_Idx := 68;
         when 404    => Stat_Idx := 27;
         when 500    => Stat_Idx := 71;
         when 503    => Stat_Idx := 28;
         when others =>
            Stat_Idx := 25;
            Has_Idx  := False;
      end case;

      if Has_Idx then
         Encode_Prefixed_Int (U64 (Stat_Idx), 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (25, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Format_Decimal (Natural (HTTP_Status), Len_Str, Len_SLen);
         Append_Plain_String (Len_Str (1 .. Len_SLen), 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  2. content-type (use static index when exact, else static name ref 44)
      if Content_Type = "text/plain;charset=utf-8" then
         Encode_Prefixed_Int (54, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      elsif Content_Type = "application/json" then
         Encode_Prefixed_Int (46, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      elsif Content_Type = "text/html;charset=utf-8" then
         Encode_Prefixed_Int (52, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (44, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Append_Plain_String (Content_Type, 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  3. optional content-length (omitted for unbounded streaming responses)
      if Has_Content_Length then
         if Body_Len = 0 then
            Encode_Prefixed_Int (4, 6, 16#C0#, Buf, Pos, W, St);
            if St /= Ok or else W > Buf'Last - Pos then
               return;
            end if;
            Pos := Pos + W;
         else
            Encode_Prefixed_Int (4, 4, 16#50#, Buf, Pos, W, St);
            if St /= Ok or else W > Buf'Last - Pos then
               return;
            end if;
            Pos := Pos + W;
            Format_U64_Decimal (Body_Len, Len_Str, Len_SLen);
            Append_Plain_String (Len_Str (1 .. Len_SLen), 7, 16#00#, Buf, Pos, St);
            if St /= Ok or else Pos > Buf'Last then
               return;
            end if;
         end if;
      end if;

      --  4. server: spark-quic-h3 (Static name ref 92)
      Encode_Prefixed_Int (92, 4, 16#50#, Buf, Pos, W, St);
      if St /= Ok or else W > Buf'Last - Pos then
         return;
      end if;
      Pos := Pos + W;
      Append_Plain_String ("spark-quic-h3", 7, 16#00#, Buf, Pos, St);
      if St /= Ok then
         return;
      end if;

      Written := Pos - 1;
      Status  := Ok;
   end Encode_Response_Headers_Ex;

   procedure Encode_Response_Headers
     (HTTP_Status : U16;
      Body_Len    : Natural;
      Buf         : out Byte_Array;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      Pos      : Positive;
      W        : Natural;
      St       : Status_Code;
      Len_Str  : String (1 .. 12);
      Len_SLen : Natural;
      Stat_Idx : Static_Index;
      Has_Idx  : Boolean := True;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      --  QPACK Field Section Prefix: Required Insert Count = 0, Delta Base = 0
      Buf (1) := 16#00#;
      Buf (2) := 16#00#;
      Pos     := 3;

      --  1. :status
      case HTTP_Status is
         when 200    => Stat_Idx := 25;
         when 204    => Stat_Idx := 64;
         when 304    => Stat_Idx := 26;
         when 400    => Stat_Idx := 67;
         when 403    => Stat_Idx := 68;
         when 404    => Stat_Idx := 27;
         when 500    => Stat_Idx := 71;
         when 503    => Stat_Idx := 28;
         when others =>
            Stat_Idx := 25;
            Has_Idx  := False;
      end case;

      if Has_Idx then
         Encode_Prefixed_Int (U64 (Stat_Idx), 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         --  Literal with static name ref :status (idx 25)
         Encode_Prefixed_Int (25, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Format_Decimal (Natural (HTTP_Status), Len_Str, Len_SLen);
         Append_Plain_String (Len_Str (1 .. Len_SLen), 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  2. content-type: text/plain;charset=utf-8 (Static index 54)
      Encode_Prefixed_Int (54, 6, 16#C0#, Buf, Pos, W, St);
      if St /= Ok or else W > Buf'Last - Pos then
         return;
      end if;
      Pos := Pos + W;

      --  3. content-length: <Body_Len> (Static index 4 if 0, else name ref 4 + literal)
      if Body_Len = 0 then
         Encode_Prefixed_Int (4, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (4, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Format_Decimal (Body_Len, Len_Str, Len_SLen);
         Append_Plain_String (Len_Str (1 .. Len_SLen), 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  4. server: spark-quic-h3 (Static name ref 92)
      Encode_Prefixed_Int (92, 4, 16#50#, Buf, Pos, W, St);
      if St /= Ok or else W > Buf'Last - Pos then
         return;
      end if;
      Pos := Pos + W;
      Append_Plain_String ("spark-quic-h3", 7, 16#00#, Buf, Pos, St);
      if St /= Ok then
         return;
      end if;

      Written := Pos - 1;
      Status  := Ok;
   end Encode_Response_Headers;

   procedure Encode_Request_Headers
     (Method    : String;
      Scheme    : String;
      Authority : String;
      Path      : String;
      Priority  : String;
      Buf       : out Byte_Array;
      Written   : out Natural;
      Status    : out Status_Code)
   is
      Pos : Positive;
      W   : Natural;
      St  : Status_Code;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      Buf (1) := 16#00#;
      Buf (2) := 16#00#;
      Pos     := 3;

      --  :method
      if Method = "GET" then
         Encode_Prefixed_Int (17, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      elsif Method = "POST" then
         Encode_Prefixed_Int (20, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      elsif Method = "HEAD" then
         Encode_Prefixed_Int (18, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (17, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Append_Plain_String (Method, 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  :scheme
      if Scheme = "https" then
         Encode_Prefixed_Int (23, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      elsif Scheme = "http" then
         Encode_Prefixed_Int (22, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (23, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Append_Plain_String (Scheme, 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  :authority (static name ref 0)
      if Authority'Length > 0 then
         Encode_Prefixed_Int (0, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Append_Plain_String (Authority, 7, 16#00#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
      end if;

      --  :path
      if Path = "/" then
         Encode_Prefixed_Int (1, 6, 16#C0#, Buf, Pos, W, St);
         if St /= Ok or else (Priority'Length > 0 and then W > Buf'Last - Pos) then
            return;
         end if;
         Pos := Pos + W;
      else
         Encode_Prefixed_Int (1, 4, 16#50#, Buf, Pos, W, St);
         if St /= Ok or else W > Buf'Last - Pos then
            return;
         end if;
         Pos := Pos + W;
         Append_Plain_String (Path, 7, 16#00#, Buf, Pos, St);
         if St /= Ok then
            return;
         end if;
      end if;

      --  Optional RFC 9218 priority header (literal name "priority")
      if Priority'Length > 0 then
         if Pos > Buf'Last then
            return;
         end if;
         Append_Plain_String ("priority", 3, 16#20#, Buf, Pos, St);
         if St /= Ok or else Pos > Buf'Last then
            return;
         end if;
         Append_Plain_String (Priority, 7, 16#00#, Buf, Pos, St);
         if St /= Ok then
            return;
         end if;
      end if;

      Written := Pos - 1;
      Status  := Ok;
   end Encode_Request_Headers;
end Sparquic.QPACK;
