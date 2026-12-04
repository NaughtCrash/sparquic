pragma SPARK_Mode (On);

with Sparquic.QPACK; use Sparquic.QPACK;

package body Sparquic.HTTP3 is

   pragma Compile_Time_Error
     (Max_H3_Path_Len /= Max_Path_Len,
      "Max_H3_Path_Len must match Sparquic.QPACK.Max_Path_Len");

   procedure Parse_Priority_Header
     (Buf  : Byte_Array;
      Len  : Natural;
      Prio : out H3_Priority)
   is
      I : Positive := 1;
      C : Byte;
   begin
      Prio := Default_H3_Priority;
      if Len = 0 then
         return;
      end if;

      while I <= Len loop
         pragma Loop_Invariant (I >= 1 and then I <= Len);
         pragma Loop_Variant (Increases => I);
         C := Buf (I);
         if C = Character'Pos ('u')
           and then Len - I >= 2
           and then Buf (I + 1) = Character'Pos ('=')
           and then Buf (I + 2) in Character'Pos ('0') .. Character'Pos ('7')
         then
            --  Ensure 'u' is at start or preceded by space/comma
            if I = 1
              or else Buf (I - 1) = Character'Pos (' ')
              or else Buf (I - 1) = Character'Pos (',')
            then
               Prio.Urgency := H3_Urgency (Buf (I + 2) - Character'Pos ('0'));
            end if;
         elsif C = Character'Pos ('i') then
            if (I = 1
                or else Buf (I - 1) = Character'Pos (' ')
                or else Buf (I - 1) = Character'Pos (','))
              and then
                (I = Len
                 or else Buf (I + 1) = Character'Pos (',')
                 or else Buf (I + 1) = Character'Pos (' ')
                 or else Buf (I + 1) = Character'Pos ('='))
            then
               if Len - I >= 2
                 and then Buf (I + 1) = Character'Pos ('=')
                 and then Buf (I + 2) = Character'Pos ('?')
               then
                  if Len - I >= 3 and then Buf (I + 3) = Character'Pos ('0') then
                     Prio.Incremental := False;
                  elsif Len - I >= 3 and then Buf (I + 3) = Character'Pos ('1') then
                     Prio.Incremental := True;
                  end if;
               else
                  Prio.Incremental := True;
               end if;
            end if;
         end if;
         exit when I = Len;
         I := I + 1;
      end loop;
   end Parse_Priority_Header;

   procedure Decode_Frame_Header
     (Buf      : Byte_Array;
      Offset   : Positive;
      Last     : Positive;
      Hdr      : out H3_Frame_Header;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      T_Val  : VarInt_Value;
      L_Val  : VarInt_Value;
      C1, C2 : Natural;
      St     : Status_Code;
   begin
      Hdr      := (Frame_Type => 0, Payload_Len => 0);
      Consumed := 0;
      Status   := Invalid_Header;

      Decode (Buf, Offset, Last, T_Val, C1, St);
      if St /= Ok or else C1 = 0 or else C1 > Last - Offset then
         return;
      end if;

      Decode (Buf, Offset + C1, Last, L_Val, C2, St);
      if St /= Ok or else C2 = 0 then
         return;
      end if;

      Hdr      := (Frame_Type => T_Val, Payload_Len => L_Val);
      Consumed := C1 + C2;
      Status   := Ok;
   end Decode_Frame_Header;

   procedure Encode_Control_Stream_Init
     (Cfg     : H3_Settings;
      Buf     : out Byte_Array;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Pay     : Byte_Array (1 .. 48) := [others => 0];
      P_Pos   : Positive             := 1;
      W       : Natural;
      St      : Status_Code;
      Out_Pos : Positive             := 1;

      procedure Emit_Setting (ID : VarInt_Value; Val : VarInt_Value)
      with
        Pre  => P_Pos <= Pay'Last + 1,
        Post => P_Pos <= Pay'Last + 1
      is
         W1, W2 : Natural;
         S1, S2 : Status_Code;
      begin
         if P_Pos > Pay'Last then
            return;
         end if;
         Encode (ID, Pay, P_Pos, W1, S1);
         if S1 = Ok and then W1 <= Pay'Last - P_Pos then
            P_Pos := P_Pos + W1;
            Encode (Val, Pay, P_Pos, W2, S2);
            if S2 = Ok and then W2 <= Pay'Last - P_Pos + 1 then
               P_Pos := P_Pos + W2;
            end if;
         end if;
      end Emit_Setting;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      --  Encode SETTINGS payload pairs
      Emit_Setting (H3_Setting_QPACK_Max_Table_Capacity, Cfg.QPACK_Max_Table_Capacity);
      Emit_Setting (H3_Setting_Max_Field_Section_Size, Cfg.Max_Field_Section_Size);
      Emit_Setting (H3_Setting_QPACK_Blocked_Streams, Cfg.QPACK_Blocked_Streams);
      if Cfg.H3_Datagram then
         Emit_Setting (H3_Setting_H3_Datagram, 1);
      end if;
      if Cfg.Enable_Connect_Protocol then
         Emit_Setting (H3_Setting_Enable_Connect_Protocol, 1);
      end if;

      --  Stream Type = 0x00 (Control Stream)
      Buf (Out_Pos) := 16#00#;
      Out_Pos := Out_Pos + 1;

      --  Frame Type = 0x04 (SETTINGS)
      Buf (Out_Pos) := 16#04#;
      Out_Pos := Out_Pos + 1;

      --  SETTINGS payload length
      Encode (VarInt_Value (P_Pos - 1), Buf, Out_Pos, W, St);
      if St /= Ok or else W > Buf'Last - Out_Pos + 1 - (P_Pos - 1) then
         return;
      end if;
      Out_Pos := Out_Pos + W;

      for I in 1 .. P_Pos - 1 loop
         pragma Loop_Invariant (Out_Pos + (P_Pos - 1) - 1 <= Buf'Last);
         pragma Loop_Invariant (Buf (1) = 16#00# and then Buf (2) = 16#04#);
         Buf (Out_Pos + I - 1) := Pay (I);
      end loop;

      Written := Out_Pos + (P_Pos - 1) - 1;
      Status  := Ok;
   end Encode_Control_Stream_Init;

   procedure Decode_Settings_Payload
     (Payload  : Byte_Array;
      Offset   : Positive;
      Last     : Natural;
      Settings : out H3_Settings;
      Status   : out Status_Code)
   is
      Pos      : Positive;
      ID, Val  : VarInt_Value;
      C1, C2   : Natural;
      St       : Status_Code;
      Seen_Cap : Boolean := False;
      Seen_MFS : Boolean := False;
      Seen_Blk : Boolean := False;
      Seen_Con : Boolean := False;
      Seen_DG  : Boolean := False;
   begin
      Settings := Default_H3_Settings;
      Status   := Ok;
      if Offset > Last then
         return;
      end if;

      Pos := Offset;
      while Pos <= Last loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Last);
         pragma Loop_Variant (Increases => Pos);

         Decode (Payload, Pos, Last, ID, C1, St);
         if St /= Ok or else C1 = 0 or else C1 > Last - Pos then
            Status := Invalid_Header;
            return;
         end if;
         Pos := Pos + C1;

         Decode (Payload, Pos, Last, Val, C2, St);
         if St /= Ok or else C2 = 0 then
            Status := Invalid_Header;
            return;
         end if;

         --  RFC 9114 Section 7.2.4.1: HTTP/2 settings 0x02..0x05 are forbidden in HTTP/3
         if ID >= 16#02# and then ID <= 16#05# then
            Status := Invalid_Header;
            return;
         elsif ID = H3_Setting_QPACK_Max_Table_Capacity then
            if Seen_Cap then
               Status := Invalid_Header;
               return;
            end if;
            Seen_Cap := True;
            Settings.QPACK_Max_Table_Capacity := Val;
         elsif ID = H3_Setting_Max_Field_Section_Size then
            if Seen_MFS then
               Status := Invalid_Header;
               return;
            end if;
            Seen_MFS := True;
            Settings.Max_Field_Section_Size := Val;
         elsif ID = H3_Setting_QPACK_Blocked_Streams then
            if Seen_Blk then
               Status := Invalid_Header;
               return;
            end if;
            Seen_Blk := True;
            Settings.QPACK_Blocked_Streams := Val;
         elsif ID = H3_Setting_Enable_Connect_Protocol then
            if Seen_Con or else Val > 1 then
               Status := Invalid_Header;
               return;
            end if;
            Seen_Con := True;
            Settings.Enable_Connect_Protocol := (Val = 1);
         elsif ID = H3_Setting_H3_Datagram then
            if Seen_DG or else Val > 1 then
               Status := Invalid_Header;
               return;
            end if;
            Seen_DG := True;
            Settings.H3_Datagram := (Val = 1);
         end if;

         exit when C2 > Last - Pos;
         Pos := Pos + C2;
      end loop;
   end Decode_Settings_Payload;

   procedure Encode_H3_Frame
     (Frame_Type : VarInt_Value;
      Payload    : Byte_Array;
      Buf        : out Byte_Array;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      W1, W2 : Natural;
      St     : Status_Code;
      Off    : Positive;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      if Buf'Length < 2 then
         return;
      end if;

      Encode (Frame_Type, Buf, 1, W1, St);
      if St /= Ok or else W1 >= Buf'Length then
         return;
      end if;

      Encode (VarInt_Value (Payload'Length), Buf, 1 + W1, W2, St);
      if St /= Ok or else W1 + W2 > Buf'Length - Payload'Length then
         return;
      end if;

      Off := 1 + W1 + W2;
      for I in 1 .. Payload'Length loop
         pragma Loop_Invariant (Off + Payload'Length - 1 <= Buf'Last);
         Buf (Off + (I - 1)) := Payload (Payload'First + (I - 1));
      end loop;

      Written := W1 + W2 + Payload'Length;
      Status  := Ok;
   end Encode_H3_Frame;

   procedure Encode_Goaway_Frame
     (Last_ID : VarInt_Value;
      Buf     : out Byte_Array;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Pay : Byte_Array (1 .. 8) := [others => 0];
      PW  : Natural;
      St  : Status_Code;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      Encode (Last_ID, Pay, 1, PW, St);
      if St /= Ok or else PW = 0 then
         return;
      end if;

      Encode_H3_Frame (H3_Frame_Goaway, Pay (1 .. PW), Buf, Written, Status);
   end Encode_Goaway_Frame;

   procedure Encode_Priority_Update_Frame
     (Stream_ID : VarInt_Value;
      Prio      : H3_Priority;
      Buf       : out Byte_Array;
      Written   : out Natural;
      Status    : out Status_Code)
   is
      Pay : Byte_Array (1 .. 16) := [others => 0];
      PW  : Natural;
      Pos : Positive;
      St  : Status_Code;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;

      Encode (Stream_ID, Pay, 1, PW, St);
      if St /= Ok or else PW = 0 or else PW > 8 then
         return;
      end if;

      Pos := 1 + PW;
      Pay (Pos)     := Character'Pos ('u');
      Pay (Pos + 1) := Character'Pos ('=');
      Pay (Pos + 2) := Byte (Character'Pos ('0') + Prio.Urgency);
      Pos := Pos + 3;
      if Prio.Incremental then
         Pay (Pos)     := Character'Pos (',');
         Pay (Pos + 1) := Character'Pos (' ');
         Pay (Pos + 2) := Character'Pos ('i');
         Pos := Pos + 3;
      end if;

      Encode_H3_Frame (H3_Frame_Priority_Update_Req, Pay (1 .. Pos - 1), Buf, Written, Status);
   end Encode_Priority_Update_Frame;

   function Is_Valid_H3_Summary_Headers (H : Request_Header_Summary) return Boolean is
      Is_Connect : constant Boolean :=
        (H.Has_Method
         and then H.Method_Len = 7
         and then H.Method (1) = Character'Pos ('C')
         and then H.Method (2) = Character'Pos ('O')
         and then H.Method (3) = Character'Pos ('N')
         and then H.Method (4) = Character'Pos ('N')
         and then H.Method (5) = Character'Pos ('E')
         and then H.Method (6) = Character'Pos ('C')
         and then H.Method (7) = Character'Pos ('T'));
   begin
      if H.Semantic_Error
        or else H.Has_Status
        or else not H.Has_Method
        or else H.Method_Len = 0
      then
         return False;
      end if;

      if H.Has_Authority
        and then (H.Authority_Len = 0
                  or else not Is_Valid_Authority_Value (H.Authority, H.Authority_Len))
      then
         return False;
      end if;

      if H.Has_Host
        and then (H.Host_Len = 0
                  or else not Is_Valid_Authority_Value (H.Host, H.Host_Len))
      then
         return False;
      end if;

      if H.Has_Authority
        and then H.Has_Host
        and then not Authority_Equals_Host (H.Authority, H.Authority_Len, H.Host, H.Host_Len)
      then
         return False;
      end if;

      if H.Has_Protocol and then not Is_Connect then
         return False;
      end if;

      if Is_Connect and then not H.Has_Protocol then
         return H.Has_Authority
           and then H.Authority_Len > 0
           and then not H.Has_Scheme
           and then not H.Has_Path;
      else
         if not H.Has_Scheme
           or else H.Scheme_Len = 0
           or else not H.Has_Path
           or else H.Path_Len = 0
         then
            return False;
         end if;
         if H.Has_Protocol and then (not H.Has_Authority or else H.Authority_Len = 0) then
            return False;
         end if;
         if not ((H.Has_Authority and then H.Authority_Len > 0)
                 or else (H.Has_Host and then H.Host_Len > 0))
         then
            return False;
         end if;
         if H.Path (1) /= Character'Pos ('/')
           and then not (H.Path_Len = 1 and then H.Path (1) = Character'Pos ('*'))
         then
            return False;
         end if;
         return True;
      end if;
   end Is_Valid_H3_Summary_Headers;

   function Is_Valid_H3_Summary_Trailers (H : Request_Header_Summary) return Boolean is
     (not H.Semantic_Error
      and then not H.Has_Method
      and then not H.Has_Scheme
      and then not H.Has_Path
      and then not H.Has_Authority
      and then not H.Has_Host
      and then not H.Has_Protocol
      and then not H.Has_Status
      and then not H.Has_Content_Length);

   procedure Check_QPACK_Decompression
     (Buf    : Byte_Array;
      Status : out Status_Code)
   with
     Pre => Buf'Last < Positive'Last
   is
      Dummy_Hdrs : Request_Header_Summary;
   begin
      Decode_Request_Field_Section (Buf, Dummy_Hdrs, Status);
      if Dummy_Hdrs.Semantic_Error and then Status = Invalid_Header then
         Status := Invalid_Header;
      end if;
   end Check_QPACK_Decompression;

   procedure Handle_H3_Request
     (Req_Bytes : Byte_Array;
      Prio_Out  : out H3_Priority;
      Resp_Buf  : out Byte_Array;
      Resp_Len  : out Natural;
      Handled   : out Boolean)
   is
      Pos          : Positive;
      Hdr          : H3_Frame_Header;
      HC           : Natural;
      St           : Status_Code;
      Pay_Len      : Natural;
      Headers      : Request_Header_Summary;
      Got_Hdrs     : Boolean         := False;
      Got_Trailers : Boolean         := False;
      Too_Large    : Boolean         := False;
      Path_Long    : Boolean         := False;
      Total_Data   : U64             := 0;
      Parsed_End   : Natural         := 0;
      Body_Buf     : Byte_Array (1 .. 512) := [others => 0];
      Body_Len     : Natural               := 0;
      QPack_Out    : Byte_Array (1 .. 128);
      QPack_Len    : Natural;
      Is_Head      : Boolean               := False;
      HTTP_Code    : U16                   := 200;
      F1_Len       : Natural;
      F2_Len       : Natural;
      Echo_Pref    : constant String       := "ECHO: ";
   begin
      Prio_Out := Default_H3_Priority;
      Resp_Buf := [others => 0];
      Resp_Len := 0;
      Handled  := False;

      if Req_Bytes'Length < 2 then
         return;
      end if;

      Pos := Req_Bytes'First;
      while Pos <= Req_Bytes'Last loop
         pragma Loop_Invariant (Pos >= Req_Bytes'First and then Pos <= Req_Bytes'Last);
         pragma Loop_Invariant (Body_Len <= Body_Buf'Length);
         pragma Loop_Variant (Increases => Pos);

         Decode_Frame_Header (Req_Bytes, Pos, Req_Bytes'Last, Hdr, HC, St);
         exit when St /= Ok or else HC = 0;

         if Hdr.Payload_Len > U64 (Req_Bytes'Last - Pos + 1 - HC) then
            exit;
         end if;
         Pay_Len := Natural (Hdr.Payload_Len);

         if Hdr.Frame_Type = H3_Frame_Settings
           or else Hdr.Frame_Type = H3_Frame_Goaway
           or else Hdr.Frame_Type = H3_Frame_Cancel_Push
           or else Hdr.Frame_Type = H3_Frame_Max_Push_ID
           or else Hdr.Frame_Type = H3_Frame_Priority_Update_Req
           or else Hdr.Frame_Type = H3_Frame_Push_Promise
         then
            return;
         end if;

         if Hdr.Frame_Type = H3_Frame_Headers and then not Got_Hdrs then
            if Pay_Len = 0 then
               return;
            end if;
            Decode_Request_Field_Section_Ex
              (Req_Bytes (Pos + HC .. Pos + HC + Pay_Len - 1), Headers, Path_Long, St);
            if St = Invalid_Header then
               return;
            elsif St = Buffer_Too_Small or else Pay_Len > H3_Max_Field_Section_Size then
               Too_Large := True;
               Path_Long := Path_Long and then Pay_Len <= H3_Max_Field_Section_Size;
               Got_Hdrs  := True;
            elsif St /= Ok or else not Is_Valid_H3_Summary_Headers (Headers) then
               return;
            else
               Got_Hdrs := True;
               if Headers.Has_Priority then
                  Parse_Priority_Header (Headers.Priority, Headers.Priority_Len, Prio_Out);
               end if;
            end if;
         elsif Hdr.Frame_Type = H3_Frame_Headers then
            if Got_Trailers then
               return;
            end if;
            if Pay_Len > 0 then
               if Pay_Len > H3_Max_Field_Section_Size then
                  return;
               end if;
               declare
                  Tr_H : Request_Header_Summary;
               begin
                  Decode_Request_Field_Section
                    (Req_Bytes (Pos + HC .. Pos + HC + Pay_Len - 1), Tr_H, St);
                  if St /= Ok or else not Is_Valid_H3_Summary_Trailers (Tr_H) then
                     return;
                  end if;
               end;
            end if;
            Got_Trailers := True;
         elsif Hdr.Frame_Type = H3_Frame_Data and then not Got_Hdrs then
            return;
         elsif Hdr.Frame_Type = H3_Frame_Data then
            if Got_Trailers or else U64 (Pay_Len) > Max_VarInt - Total_Data then
               return;
            end if;
            Total_Data := Total_Data + U64 (Pay_Len);
            if not Too_Large
              and then Headers.Has_Content_Length
              and then Total_Data > Headers.Content_Length
            then
               return;
            end if;
            if Pay_Len > 0 and then not Too_Large then
               declare
                  Take : constant Natural := Natural'Min (Pay_Len, Body_Buf'Length - Body_Len);
               begin
                  for I in 1 .. Take loop
                     pragma Loop_Invariant (Body_Len + Take <= Body_Buf'Length);
                     Body_Buf (Body_Len + I) := Req_Bytes (Pos + HC + I - 1);
                  end loop;
                  Body_Len := Body_Len + Take;
               end;
            end if;
         end if;

         Parsed_End := (Pos - Req_Bytes'First) + HC + Pay_Len;
         exit when HC + Pay_Len > Req_Bytes'Last - Pos;
         Pos := Pos + HC + Pay_Len;
      end loop;

      if not Got_Hdrs
        or else Parsed_End /= Req_Bytes'Length
        or else (not Too_Large
                 and then Headers.Has_Content_Length
                 and then Total_Data /= Headers.Content_Length)
      then
         return;
      end if;

      if Too_Large then
         --  RFC 9110 §15.5.15: over-long request-target -> 414; other oversize -> 431.
         HTTP_Code := (if Path_Long then 414 else 431);
         Is_Head   := True;
         Body_Len  := 0;
      else
         if Headers.Has_Method
           and then Headers.Method_Len = 4
           and then Headers.Method (1) = Character'Pos ('H')
           and then Headers.Method (2) = Character'Pos ('E')
           and then Headers.Method (3) = Character'Pos ('A')
           and then Headers.Method (4) = Character'Pos ('D')
         then
            Is_Head := True;
         end if;

         --  Build response body: echo POST body if provided, else "ECHO: <path>"
         if Body_Len = 0 then
            for I in 1 .. Echo_Pref'Length loop
               Body_Buf (I) := Byte (Character'Pos (Echo_Pref (I)));
            end loop;
            Body_Len := Echo_Pref'Length;
            if Headers.Has_Path and then Headers.Path_Len > 0 then
               if Headers.Path_Len > Body_Buf'Length - Body_Len then
                  --  This single-datagram helper cannot carry the complete echo;
                  --  reject explicitly instead of returning a shortened path.
                  HTTP_Code := 414;
                  Is_Head   := True;
                  Body_Len  := 0;
               else
                  for I in 1 .. Headers.Path_Len loop
                     pragma Loop_Invariant (Body_Len + Headers.Path_Len <= Body_Buf'Length);
                     Body_Buf (Body_Len + I) := Headers.Path (I);
                  end loop;
                  Body_Len := Body_Len + Headers.Path_Len;
               end if;
            else
               Body_Buf (Body_Len + 1) := Character'Pos ('/');
               Body_Len := Body_Len + 1;
            end if;
         end if;
      end if;

      --  Encode QPACK HEADERS block
      Encode_Response_Headers
        (HTTP_Status => HTTP_Code,
         Body_Len    => Body_Len,
         Buf         => QPack_Out,
         Written     => QPack_Len,
         Status      => St);
      if St /= Ok or else QPack_Len = 0 then
         return;
      end if;

      --  Frame 1: HTTP/3 HEADERS
      Encode_H3_Frame
        (Frame_Type => H3_Frame_Headers,
         Payload    => QPack_Out (1 .. QPack_Len),
         Buf        => Resp_Buf,
         Written    => F1_Len,
         Status     => St);
      if St /= Ok or else F1_Len = 0 then
         return;
      end if;

      --  Frame 2: HTTP/3 DATA (omitted for HEAD or 0-length body)
      if not Is_Head and then Body_Len > 0 then
         declare
            Data_Frame : Byte_Array (1 .. 540);
         begin
            Encode_H3_Frame
              (Frame_Type => H3_Frame_Data,
               Payload    => Body_Buf (1 .. Body_Len),
               Buf        => Data_Frame,
               Written    => F2_Len,
               Status     => St);
            if St /= Ok or else F2_Len = 0 or else F2_Len > Resp_Buf'Length - F1_Len then
               --  HEADERS already advertised content-length = Body_Len; never emit a
               --  response whose DATA would be missing or shortened.
               Resp_Len := 0;
               Handled  := False;
               return;
            end if;
            for I in 1 .. F2_Len loop
               pragma Loop_Invariant (F1_Len + F2_Len <= Resp_Buf'Length);
               Resp_Buf (F1_Len + I) := Data_Frame (I);
            end loop;
            Resp_Len := F1_Len + F2_Len;
         end;
      else
         Resp_Len := F1_Len;
      end if;

      Handled := True;
   end Handle_H3_Request;

   procedure Encode_Data_Frame_Header
     (Payload_Len : U64;
      Buf         : out Byte_Array;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      Safe_Len : constant VarInt_Value :=
        (if Payload_Len <= Max_VarInt then Payload_Len else Max_VarInt);
      W        : Natural;
      St       : Status_Code;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;
      Buf (1) := 16#00#;
      Encode (Safe_Len, Buf, 2, W, St);
      if St = Ok and then W >= 1 and then W <= 8 then
         Written := 1 + W;
         Status  := Ok;
      end if;
   end Encode_Data_Frame_Header;

   procedure Build_H3_Headers_Frame
     (HTTP_Status        : U16;
      Content_Type       : String;
      Has_Content_Length : Boolean;
      Body_Len           : U64;
      Buf                : out Byte_Array;
      Written            : out Natural;
      Status             : out Status_Code)
   is
      QPack_Out : Byte_Array (1 .. 140);
      QPack_Len : Natural;
      St        : Status_Code;
   begin
      Buf     := [others => 0];
      Written := 0;
      Status  := Buffer_Too_Small;
      Encode_Response_Headers_Ex
        (HTTP_Status        => HTTP_Status,
         Content_Type       => Content_Type,
         Has_Content_Length => Has_Content_Length,
         Body_Len           => Body_Len,
         Buf                => QPack_Out,
         Written            => QPack_Len,
         Status             => St);
      if St /= Ok or else QPack_Len = 0 then
         return;
      end if;
      Encode_H3_Frame
        (Frame_Type => H3_Frame_Headers,
         Payload    => QPack_Out (1 .. QPack_Len),
         Buf        => Buf,
         Written    => Written,
         Status     => Status);
   end Build_H3_Headers_Frame;

   procedure Process_Control_Stream_Incremental
     (Buf           : Byte_Array;
      Seen_Settings : in out Boolean;
      Events        : out H3_Control_Events;
      Consumed      : out Natural)
   is
      Pos     : Positive;
      Hdr     : H3_Frame_Header;
      HC      : Natural;
      St      : Status_Code;
      Pay_Len : Natural;
   begin
      Consumed := 0;
      Events :=
        (Got_Settings    => False,
         Settings        => Default_H3_Settings,
         Has_Prio_Update => False,
         Prio_Stream_ID  => 0,
         Prio_Value      => Default_H3_Priority,
         Got_Goaway      => False,
         Goaway_ID       => 0,
         Error_Code      => 0);
      if Buf'Length < 2 then
         return;
      end if;

      Pos := Buf'First;
      while Pos <= Buf'Last loop
         pragma Loop_Invariant
           (Pos >= Buf'First
            and then Pos <= Buf'Last
            and then Consumed <= Pos - Buf'First);
         pragma Loop_Invariant
           ((if Seen_Settings'Loop_Entry then Seen_Settings and then not Events.Got_Settings)
            and then Events.Got_Settings = (Seen_Settings and then not Seen_Settings'Loop_Entry)
            and then (if Consumed > 0 then Seen_Settings)
            and then Events.Error_Code = 0);
         pragma Loop_Variant (Increases => Pos);

         Decode_Frame_Header (Buf, Pos, Buf'Last, Hdr, HC, St);
         exit when St /= Ok or else HC = 0;

         if Hdr.Payload_Len > U64 (Buf'Last - Pos + 1 - HC) then
            exit;
         end if;
         Pay_Len := Natural (Hdr.Payload_Len);

         if not Seen_Settings then
            if Hdr.Frame_Type /= H3_Frame_Settings then
               Events.Error_Code := H3_Missing_Settings;
               return;
            end if;
         end if;

         if Hdr.Frame_Type = H3_Frame_Settings then
            if Seen_Settings then
               Events.Error_Code := H3_Frame_Unexpected;
               return;
            end if;
            if Pay_Len > 0 then
               Decode_Settings_Payload
                 (Buf, Pos + HC, Pos + HC + Pay_Len - 1, Events.Settings, St);
               if St /= Ok then
                  Events.Error_Code := H3_Settings_Error;
                  return;
               end if;
            end if;
            Seen_Settings       := True;
            Events.Got_Settings := True;

         elsif Hdr.Frame_Type = H3_Frame_Data
           or else Hdr.Frame_Type = H3_Frame_Headers
           or else Hdr.Frame_Type = H3_Frame_Push_Promise
         then
            Events.Error_Code := H3_Frame_Unexpected;
            return;

         elsif Hdr.Frame_Type = H3_Frame_Priority_Update_Req then
            if Pay_Len = 0 then
               Events.Error_Code := H3_Frame_Error;
               return;
            end if;
            declare
               Target_SID : VarInt_Value;
               C_SID      : Natural;
               P_Start    : constant Positive := Pos + HC;
               P_End      : constant Positive := P_Start + Pay_Len - 1;
            begin
               Decode (Buf, P_Start, P_End, Target_SID, C_SID, St);
               if St /= Ok or else C_SID = 0 then
                  Events.Error_Code := H3_Frame_Error;
                  return;
               end if;
               Events.Has_Prio_Update := True;
               Events.Prio_Stream_ID  := Target_SID;
               if C_SID < Pay_Len then
                  declare
                     P_Len : constant Positive := Pay_Len - C_SID;
                     P_Buf : Byte_Array (1 .. P_Len);
                  begin
                     for I in 1 .. P_Len loop
                        pragma Loop_Invariant (P_Start + C_SID + P_Len - 1 <= P_End);
                        P_Buf (I) := Buf (P_Start + C_SID + I - 1);
                     end loop;
                     Parse_Priority_Header (P_Buf, P_Len, Events.Prio_Value);
                  end;
               else
                  Events.Prio_Value := Default_H3_Priority;
               end if;
            end;

         elsif Hdr.Frame_Type = H3_Frame_Goaway then
            if Pay_Len = 0 then
               Events.Error_Code := H3_Frame_Error;
               return;
            end if;
            declare
               GA_ID : VarInt_Value;
               C_GA  : Natural;
            begin
               Decode (Buf, Pos + HC, Pos + HC + Pay_Len - 1, GA_ID, C_GA, St);
               if St /= Ok or else C_GA /= Pay_Len then
                  Events.Error_Code := H3_Frame_Error;
                  return;
               end if;
               Events.Got_Goaway := True;
               Events.Goaway_ID  := GA_ID;
            end;
         end if;

         Consumed := (Pos - Buf'First) + HC + Pay_Len;
         exit when HC + Pay_Len > Buf'Last - Pos;
         Pos := Pos + HC + Pay_Len;
      end loop;
   end Process_Control_Stream_Incremental;

   procedure Process_Control_Stream_Bytes
     (Buf           : Byte_Array;
      Seen_Settings : in out Boolean;
      Events        : out H3_Control_Events)
   is
      Dummy_C : Natural;
   begin
      Process_Control_Stream_Incremental (Buf, Seen_Settings, Events, Dummy_C);
      pragma Unreferenced (Dummy_C);
   end Process_Control_Stream_Bytes;

   procedure Inspect_H3_Request_Fast
     (Req_Bytes : Byte_Array;
      Info      : out H3_Fast_Request_Info;
      Init_Body : in out Datagram_Buffer)
   is
      Pos      : Positive;
      Hdr      : H3_Frame_Header;
      HC       : Natural;
      St       : Status_Code;
      Avail    : Natural;
      Headers   : Request_Header_Summary;
      Got_Hdrs  : Boolean := False;
      Path_Long : Boolean;
   begin
      Info :=
        (Valid              => False,
         Bad_Headers        => False,
         Header_Too_Large   => False,
         URI_Too_Long       => False,
         Proto_Error        => 0,
         Is_Head            => False,
         Is_Post_Put        => False,
         Has_Content_Length => False,
         Content_Length     => 0,
         Total_Data_Bytes   => 0,
         Saw_Trailers       => False,
         Consumed_Bytes     => 0,
         Path               => [others => 0],
         Path_Len           => 0,
         Prio               => Default_H3_Priority,
         Init_Body_Len      => 0,
         Rem_Data_Bytes     => 0);

      if Req_Bytes'Length < 2 then
         return;
      end if;

      Pos := Req_Bytes'First;
      while Pos <= Req_Bytes'Last loop
         pragma Loop_Invariant
           (Pos >= Req_Bytes'First
            and then Pos <= Req_Bytes'Last
            and then Info.Path_Len <= Max_H3_Path_Len
            and then Info.Init_Body_Len <= Max_Datagram_Size
            and then Info.Consumed_Bytes <= Pos - Req_Bytes'First
            and then Info.Consumed_Bytes <= Req_Bytes'Length);
         pragma Loop_Invariant
           (Info.Proto_Error = 0
            and then not Info.Header_Too_Large
            and then Info.Valid = Got_Hdrs);
         pragma Loop_Variant (Increases => Pos);

         Decode_Frame_Header (Req_Bytes, Pos, Req_Bytes'Last, Hdr, HC, St);
         exit when St /= Ok or else HC = 0;

         Avail := Req_Bytes'Last - Pos + 1 - HC;

         if Hdr.Frame_Type = H3_Frame_Settings
           or else Hdr.Frame_Type = H3_Frame_Goaway
           or else Hdr.Frame_Type = H3_Frame_Cancel_Push
           or else Hdr.Frame_Type = H3_Frame_Max_Push_ID
           or else Hdr.Frame_Type = H3_Frame_Priority_Update_Req
           or else Hdr.Frame_Type = H3_Frame_Push_Promise
         then
            Info.Valid       := False;
            Info.Proto_Error := H3_Frame_Unexpected;
            return;
         end if;

         if not Got_Hdrs then
            if Hdr.Frame_Type = H3_Frame_Data then
               Info.Proto_Error := H3_Frame_Unexpected;
               return;
            elsif Hdr.Frame_Type = H3_Frame_Headers then
               if Hdr.Payload_Len > U64 (H3_Max_Field_Section_Size) then
                  if Hdr.Payload_Len <= U64 (Avail) then
                     Check_QPACK_Decompression
                       (Req_Bytes (Pos + HC .. Pos + HC + Natural (Hdr.Payload_Len) - 1), St);
                     if St = Invalid_Header then
                        Info.Proto_Error := H3_QPACK_Decompression_Failed;
                        return;
                     end if;
                  end if;
                  Info.Valid            := True;
                  Info.Header_Too_Large := True;
                  Info.Consumed_Bytes   := Req_Bytes'Length;
                  return;
               end if;
               if Hdr.Payload_Len > U64 (Avail) then
                  return;
               end if;
               declare
                  Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
               begin
                  if Pay_Len = 0 then
                     Info.Proto_Error := H3_Message_Error;
                     return;
                  end if;
                  Decode_Request_Field_Section_Ex
                    (Req_Bytes (Pos + HC .. Pos + HC + Pay_Len - 1), Headers, Path_Long, St);
                  if St = Invalid_Header then
                     Info.Proto_Error := H3_QPACK_Decompression_Failed;
                     return;
                  elsif St = Buffer_Too_Small and then Path_Long then
                     Info.Valid          := True;
                     Info.URI_Too_Long   := True;
                     Info.Consumed_Bytes := Req_Bytes'Length;
                     return;
                  elsif St = Buffer_Too_Small then
                     Info.Valid            := True;
                     Info.Header_Too_Large := True;
                     Info.Consumed_Bytes   := Req_Bytes'Length;
                     return;
                  elsif St /= Ok then
                     Info.Proto_Error := H3_Message_Error;
                     return;
                  end if;
                  if not Is_Valid_H3_Summary_Headers (Headers) then
                     Info.Proto_Error := H3_Message_Error;
                     return;
                  end if;
                  Got_Hdrs                := True;
                  Info.Valid              := True;
                  Info.Has_Content_Length := Headers.Has_Content_Length;
                  Info.Content_Length     := Headers.Content_Length;
                  if Headers.Has_Priority then
                     Parse_Priority_Header (Headers.Priority, Headers.Priority_Len, Info.Prio);
                  end if;
                  if Headers.Has_Method then
                     if Headers.Method_Len = 4
                       and then Headers.Method (1) = Character'Pos ('H')
                       and then Headers.Method (2) = Character'Pos ('E')
                       and then Headers.Method (3) = Character'Pos ('A')
                       and then Headers.Method (4) = Character'Pos ('D')
                     then
                        Info.Is_Head := True;
                     elsif (Headers.Method_Len = 4
                            and then Headers.Method (1) = Character'Pos ('P')
                            and then Headers.Method (2) = Character'Pos ('O')
                            and then Headers.Method (3) = Character'Pos ('S')
                            and then Headers.Method (4) = Character'Pos ('T'))
                       or else
                         (Headers.Method_Len = 3
                          and then Headers.Method (1) = Character'Pos ('P')
                          and then Headers.Method (2) = Character'Pos ('U')
                          and then Headers.Method (3) = Character'Pos ('T'))
                     then
                        Info.Is_Post_Put := True;
                     end if;
                  end if;
                  if Headers.Has_Path and then Headers.Path_Len > 0 then
                     --  Byte-exact copy of the complete accepted :path (no truncation).
                     Info.Path     := Headers.Path;
                     Info.Path_Len := Headers.Path_Len;
                     pragma Assert
                       (for all I in 1 .. Info.Path_Len => Info.Path (I) = Headers.Path (I));
                  else
                     Info.Path (1) := Character'Pos ('/');
                     Info.Path_Len := 1;
                  end if;
                  Info.Consumed_Bytes :=
                    Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Pay_Len);
                  exit when HC + Pay_Len > Req_Bytes'Last - Pos;
                  Pos := Pos + HC + Pay_Len;
               end;
            else
               if Hdr.Payload_Len > U64 (Avail) then
                  return;
               end if;
               declare
                  Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
               begin
                  Info.Consumed_Bytes :=
                    Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Pay_Len);
                  exit when HC + Pay_Len > Req_Bytes'Last - Pos;
                  Pos := Pos + HC + Pay_Len;
               end;
            end if;
         else
            if Hdr.Frame_Type = H3_Frame_Data then
               if Info.Saw_Trailers then
                  Info.Valid       := False;
                  Info.Proto_Error := H3_Frame_Unexpected;
                  return;
               end if;
               if Hdr.Payload_Len > Max_VarInt - Info.Total_Data_Bytes then
                  Info.Valid       := False;
                  Info.Proto_Error := H3_Message_Error;
                  return;
               end if;
               Info.Total_Data_Bytes := Info.Total_Data_Bytes + Hdr.Payload_Len;
               if Info.Has_Content_Length
                 and then Info.Total_Data_Bytes > Info.Content_Length
               then
                  Info.Valid       := False;
                  Info.Proto_Error := H3_Message_Error;
                  return;
               end if;
               declare
                  Slice_Len : constant Natural :=
                    Natural (U64'Min (Hdr.Payload_Len, U64 (Avail)));
                  Room      : constant Natural := Max_Datagram_Size - Info.Init_Body_Len;
                  Copy_N    : constant Natural := Natural'Min (Slice_Len, Room);
               begin
                  for I in 1 .. Copy_N loop
                     pragma Loop_Invariant
                       (Info.Init_Body_Len + Copy_N <= Max_Datagram_Size
                        and then Pos + HC + Copy_N - 1 <= Req_Bytes'Last);
                     Init_Body (Info.Init_Body_Len + I) := Req_Bytes (Pos + HC + I - 1);
                  end loop;
                  Info.Init_Body_Len := Info.Init_Body_Len + Copy_N;
                  if Hdr.Payload_Len > U64 (Copy_N) then
                     Info.Rem_Data_Bytes := Hdr.Payload_Len - U64 (Copy_N);
                     Info.Consumed_Bytes :=
                       Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Copy_N);
                     return;
                  end if;
                  Info.Consumed_Bytes :=
                    Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Copy_N);
                  exit when HC + Copy_N > Req_Bytes'Last - Pos;
                  Pos := Pos + HC + Copy_N;
               end;
            elsif Hdr.Frame_Type = H3_Frame_Headers then
               if Info.Saw_Trailers then
                  Info.Valid       := False;
                  Info.Proto_Error := H3_Frame_Unexpected;
                  return;
               end if;
               if Hdr.Payload_Len > U64 (H3_Max_Field_Section_Size) then
                  if Hdr.Payload_Len <= U64 (Avail) then
                     Check_QPACK_Decompression
                       (Req_Bytes (Pos + HC .. Pos + HC + Natural (Hdr.Payload_Len) - 1), St);
                     if St = Invalid_Header then
                        Info.Valid       := False;
                        Info.Proto_Error := H3_QPACK_Decompression_Failed;
                        return;
                     end if;
                  end if;
                  Info.Valid       := False;
                  Info.Proto_Error := H3_Message_Error;
                  return;
               end if;
               if Hdr.Payload_Len > U64 (Avail) then
                  return;
               end if;
               declare
                  Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
                  Tr_Hdrs : Request_Header_Summary;
               begin
                  if Pay_Len > 0 then
                     Decode_Request_Field_Section
                       (Req_Bytes (Pos + HC .. Pos + HC + Pay_Len - 1), Tr_Hdrs, St);
                     if St = Invalid_Header then
                        Info.Valid       := False;
                        Info.Proto_Error := H3_QPACK_Decompression_Failed;
                        return;
                     elsif St /= Ok or else not Is_Valid_H3_Summary_Trailers (Tr_Hdrs) then
                        Info.Valid       := False;
                        Info.Proto_Error := H3_Message_Error;
                        return;
                     end if;
                  end if;
                  Info.Saw_Trailers   := True;
                  Info.Consumed_Bytes :=
                    Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Pay_Len);
                  exit when HC + Pay_Len > Req_Bytes'Last - Pos;
                  Pos := Pos + HC + Pay_Len;
               end;
            else
               if Hdr.Payload_Len > U64 (Avail) then
                  return;
               end if;
               declare
                  Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
               begin
                  Info.Consumed_Bytes :=
                    Natural'Min (Req_Bytes'Length, (Pos - Req_Bytes'First) + HC + Pay_Len);
                  exit when HC + Pay_Len > Req_Bytes'Last - Pos;
                  Pos := Pos + HC + Pay_Len;
               end;
            end if;
         end if;
      end loop;
   end Inspect_H3_Request_Fast;

   procedure Inspect_H3_Request_Start
     (Req_Bytes : Byte_Array;
      Info      : out H3_Request_Start_Info)
   is
      Fast_Info : H3_Fast_Request_Info;
   begin
      Info :=
        (Valid              => False,
         Bad_Headers        => False,
         Header_Too_Large   => False,
         URI_Too_Long       => False,
         Proto_Error        => 0,
         Is_Head            => False,
         Is_Post_Put        => False,
         Has_Content_Length => False,
         Content_Length     => 0,
         Total_Data_Bytes   => 0,
         Saw_Trailers       => False,
         Consumed_Bytes     => 0,
         Path               => [others => 0],
         Path_Len           => 0,
         Prio               => Default_H3_Priority,
         Init_Body          => [others => 0],
         Init_Body_Len      => 0,
         Rem_Data_Bytes     => 0);
      Inspect_H3_Request_Fast (Req_Bytes, Fast_Info, Info.Init_Body);
      Info.Valid              := Fast_Info.Valid;
      Info.Bad_Headers        := Fast_Info.Bad_Headers;
      Info.Header_Too_Large   := Fast_Info.Header_Too_Large;
      Info.URI_Too_Long       := Fast_Info.URI_Too_Long;
      Info.Proto_Error        := Fast_Info.Proto_Error;
      Info.Is_Head            := Fast_Info.Is_Head;
      Info.Is_Post_Put        := Fast_Info.Is_Post_Put;
      Info.Has_Content_Length := Fast_Info.Has_Content_Length;
      Info.Content_Length     := Fast_Info.Content_Length;
      Info.Total_Data_Bytes   := Fast_Info.Total_Data_Bytes;
      Info.Saw_Trailers       := Fast_Info.Saw_Trailers;
      Info.Consumed_Bytes     := Fast_Info.Consumed_Bytes;
      Info.Path               := Fast_Info.Path;
      Info.Path_Len           := Fast_Info.Path_Len;
      Info.Prio               := Fast_Info.Prio;
      Info.Init_Body_Len      := Fast_Info.Init_Body_Len;
      Info.Rem_Data_Bytes     := Fast_Info.Rem_Data_Bytes;
   end Inspect_H3_Request_Start;

   procedure Parse_H3_Body_Chunk_Incremental
     (Chunk_Bytes  : Byte_Array;
      Rem_Data     : in out U64;
      Body_Out     : out Datagram_Buffer;
      Body_Len     : out Natural;
      Consumed     : out Natural;
      Proto_Error  : out U64;
      Saw_Trailers : in out Boolean;
      Declared_Add : out U64)
   is
      Pos   : Positive;
      Hdr   : H3_Frame_Header;
      HC    : Natural;
      St    : Status_Code;
      Avail : Natural;
   begin
      Body_Out     := [others => 0];
      Body_Len     := 0;
      Consumed     := 0;
      Proto_Error  := 0;
      Declared_Add := 0;

      if Chunk_Bytes'Length = 0 then
         return;
      end if;
      Pos := Chunk_Bytes'First;

      --  1. Drain remaining payload bytes from an in-progress multi-chunk DATA frame
      if Rem_Data > 0 then
         declare
            Max_Take : constant Natural := Natural'Min (Chunk_Bytes'Length, Max_Datagram_Size);
            Take     : constant Natural :=
              Natural (U64'Min (U64 (Max_Take), Rem_Data));
         begin
            for I in 1 .. Take loop
               pragma Loop_Invariant
                 (Take <= Chunk_Bytes'Length and then Take <= Max_Datagram_Size);
               Body_Out (I) := Chunk_Bytes (Chunk_Bytes'First + I - 1);
            end loop;
            Body_Len := Take;
            Consumed := Take;
            Rem_Data := Rem_Data - U64 (Take);
            if Take = Chunk_Bytes'Length or else Body_Len = Max_Datagram_Size then
               return;
            end if;
            Pos := Chunk_Bytes'First + Take;
         end;
      end if;

      --  2. Parse any subsequent HTTP/3 DATA / trailer / GREASE frames in this chunk
      while Pos <= Chunk_Bytes'Last loop
         pragma Loop_Invariant
           (Pos >= Chunk_Bytes'First
            and then Pos <= Chunk_Bytes'Last
            and then Body_Len <= Max_Datagram_Size
            and then Consumed = Pos - Chunk_Bytes'First
            and then Consumed <= Chunk_Bytes'Length
            and then Declared_Add <= Max_VarInt);
         pragma Loop_Variant (Increases => Pos);

         Decode_Frame_Header (Chunk_Bytes, Pos, Chunk_Bytes'Last, Hdr, HC, St);
         exit when St /= Ok or else HC = 0;

         Avail := Chunk_Bytes'Last - Pos + 1 - HC;
         if Hdr.Frame_Type = H3_Frame_Settings
           or else Hdr.Frame_Type = H3_Frame_Goaway
           or else Hdr.Frame_Type = H3_Frame_Cancel_Push
           or else Hdr.Frame_Type = H3_Frame_Max_Push_ID
           or else Hdr.Frame_Type = H3_Frame_Priority_Update_Req
           or else Hdr.Frame_Type = H3_Frame_Push_Promise
         then
            Proto_Error := H3_Frame_Unexpected;
            return;
         elsif Hdr.Frame_Type = H3_Frame_Data then
            if Saw_Trailers then
               Proto_Error := H3_Frame_Unexpected;
               return;
            end if;
            if Hdr.Payload_Len > Max_VarInt - Declared_Add then
               Proto_Error := H3_Message_Error;
               return;
            end if;
            Declared_Add := Declared_Add + Hdr.Payload_Len;
            declare
               Slice_Len : constant Natural :=
                 Natural (U64'Min (Hdr.Payload_Len, U64 (Avail)));
               Room      : constant Natural := Max_Datagram_Size - Body_Len;
               Copy_N    : constant Natural := Natural'Min (Slice_Len, Room);
            begin
               for I in 1 .. Copy_N loop
                  pragma Loop_Invariant
                    (Body_Len + Copy_N <= Max_Datagram_Size
                     and then Pos + HC + Copy_N - 1 <= Chunk_Bytes'Last);
                  Body_Out (Body_Len + I) := Chunk_Bytes (Pos + HC + I - 1);
               end loop;
               Body_Len := Body_Len + Copy_N;
               Consumed := (Pos - Chunk_Bytes'First) + HC + Copy_N;
               if Hdr.Payload_Len > U64 (Copy_N) then
                  Rem_Data := Hdr.Payload_Len - U64 (Copy_N);
                  return;
               end if;
               exit when HC + Copy_N > Chunk_Bytes'Last - Pos
                 or else Body_Len = Max_Datagram_Size;
               Pos := Pos + HC + Copy_N;
            end;
         elsif Hdr.Frame_Type = H3_Frame_Headers then
            if Saw_Trailers then
               Proto_Error := H3_Frame_Unexpected;
               return;
            end if;
            if Hdr.Payload_Len > U64 (H3_Max_Field_Section_Size) then
               if Hdr.Payload_Len <= U64 (Avail) then
                  Check_QPACK_Decompression
                    (Chunk_Bytes (Pos + HC .. Pos + HC + Natural (Hdr.Payload_Len) - 1), St);
                  if St = Invalid_Header then
                     Proto_Error := H3_QPACK_Decompression_Failed;
                     return;
                  end if;
               end if;
               Proto_Error := H3_Message_Error;
               return;
            end if;
            if Hdr.Payload_Len > U64 (Avail) then
               return;
            end if;
            declare
               Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
               Tr_Hdrs : Request_Header_Summary;
            begin
               if Pay_Len > 0 then
                  Decode_Request_Field_Section
                    (Chunk_Bytes (Pos + HC .. Pos + HC + Pay_Len - 1), Tr_Hdrs, St);
                  if St = Invalid_Header then
                     Proto_Error := H3_QPACK_Decompression_Failed;
                     return;
                  elsif St /= Ok or else not Is_Valid_H3_Summary_Trailers (Tr_Hdrs) then
                     Proto_Error := H3_Message_Error;
                     return;
                  end if;
               end if;
               Saw_Trailers := True;
               Consumed     := (Pos - Chunk_Bytes'First) + HC + Pay_Len;
               pragma Assert (Consumed <= Chunk_Bytes'Length);
               exit when HC + Pay_Len > Chunk_Bytes'Last - Pos;
               Pos := Pos + HC + Pay_Len;
            end;
         else
            if Hdr.Payload_Len > U64 (Avail) then
               return;
            end if;
            declare
               Pay_Len : constant Natural := Natural (Hdr.Payload_Len);
            begin
               Consumed := (Pos - Chunk_Bytes'First) + HC + Pay_Len;
               pragma Assert (Consumed <= Chunk_Bytes'Length);
               exit when HC + Pay_Len > Chunk_Bytes'Last - Pos;
               Pos := Pos + HC + Pay_Len;
            end;
         end if;
      end loop;
   end Parse_H3_Body_Chunk_Incremental;

   procedure Parse_H3_Body_Chunk
     (Chunk_Bytes : Byte_Array;
      Rem_Data    : in out U64;
      Body_Out    : out Datagram_Buffer;
      Body_Len    : out Natural;
      Proto_Error : out U64)
   is
      Dummy_C  : Natural;
      Dummy_Tr : Boolean := False;
      Dummy_D  : U64;
   begin
      Parse_H3_Body_Chunk_Incremental
        (Chunk_Bytes, Rem_Data, Body_Out, Body_Len, Dummy_C, Proto_Error,
         Dummy_Tr, Dummy_D);
      pragma Unreferenced (Dummy_C);
      pragma Unreferenced (Dummy_Tr);
      pragma Unreferenced (Dummy_D);
   end Parse_H3_Body_Chunk;

   procedure Sanitize_Static_Path
     (Raw_Path   : Byte_Array;
      Raw_Len    : Natural;
      Clean_Path : out Byte_Array;
      Clean_Len  : out Natural;
      Safe       : out Boolean)
   is
      Eff_Len : Natural := 0;
      Slash   : constant Byte := Character'Pos ('/');
      Dot     : constant Byte := Character'Pos ('.');
   begin
      Clean_Path := [others => 0];
      Clean_Len  := 0;
      Safe       := False;

      if Raw_Len = 0 or else Raw_Path (1) /= Slash then
         return;
      end if;

      --  Strip ?query or #fragment
      for I in 1 .. Raw_Len loop
         pragma Loop_Invariant (Eff_Len = I - 1);
         exit when Raw_Path (I) = Character'Pos ('?')
           or else Raw_Path (I) = Character'Pos ('#');
         Eff_Len := I;
      end loop;

      if Eff_Len = 0 then
         return;
      end if;

      --  Map "/" -> "index.html"
      if Eff_Len = 1 then
         Clean_Path (1 .. 10) :=
           [Character'Pos ('i'), Character'Pos ('n'), Character'Pos ('d'),
            Character'Pos ('e'), Character'Pos ('x'), Character'Pos ('.'),
            Character'Pos ('h'), Character'Pos ('t'), Character'Pos ('m'),
            Character'Pos ('l')];
         Clean_Len := 10;
         Safe      := True;
         return;
      end if;

      --  Strip leading '/', cap length to 128, reject dotfiles/traversal/backslashes/double-slashes
      if Eff_Len - 1 > 128 then
         return;
      end if;

      for I in 2 .. Eff_Len loop
         pragma Loop_Invariant (Eff_Len - 1 <= 128 and then Eff_Len <= Raw_Len);
         pragma Loop_Invariant
           ((for all J in 1 .. I - 2 => Clean_Path (J) = Raw_Path (J + 1))
            and then (for all J in 1 .. I - 2 => Is_Safe_Path_Byte (Clean_Path (J)))
            and then (if I > 2 then
                        Clean_Path (1) /= Slash and then Clean_Path (1) /= Dot)
            and then (for all J in 1 .. I - 3 =>
                        (if Clean_Path (J) = Slash then
                           Clean_Path (J + 1) /= Slash and then Clean_Path (J + 1) /= Dot))
            and then (for all J in 1 .. I - 2 =>
                        (if Clean_Path (J) = Slash then J /= Eff_Len - 1)));
         declare
            C    : constant Byte     := Raw_Path (I);
            OutI : constant Positive := I - 1;
         begin
            if C < 32 or else C >= 127 or else C = Character'Pos ('\') then
               Clean_Path := [others => 0];
               Clean_Len  := 0;
               return;
            end if;
            if C = Slash
              and then (OutI = 1 or else OutI = Eff_Len - 1 or else Raw_Path (I - 1) = Slash)
            then
               Clean_Path := [others => 0];
               Clean_Len  := 0;
               return;
            end if;
            if C = Dot and then (OutI = 1 or else Raw_Path (I - 1) = Slash) then
               Clean_Path := [others => 0];
               Clean_Len  := 0;
               return;
            end if;
            Clean_Path (OutI) := C;
         end;
      end loop;

      Clean_Len := Eff_Len - 1;
      Safe      := True;
   end Sanitize_Static_Path;

   function Has_Suffix (B : Byte_Array; Len : Natural; Suf : String) return Boolean
   with
     Pre => B'First = 1 and then Len <= B'Length
   is
   begin
      if Len < Suf'Length then
         return False;
      end if;
      for K in Suf'Range loop
         pragma Loop_Invariant (Len >= Suf'Length);
         if B (Len - Suf'Length + 1 + (K - Suf'First)) /= Byte (Character'Pos (Suf (K))) then
            return False;
         end if;
      end loop;
      return True;
   end Has_Suffix;

   function Detect_MIME_Type
     (Clean_Path : Byte_Array;
      Clean_Len  : Natural) return String
   is
   begin
      if Has_Suffix (Clean_Path, Clean_Len, ".html")
        or else Has_Suffix (Clean_Path, Clean_Len, ".htm")
      then
         return "text/html;charset=utf-8";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".json") then
         return "application/json";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".js")
        or else Has_Suffix (Clean_Path, Clean_Len, ".mjs")
      then
         return "application/javascript";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".css") then
         return "text/css";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".txt")
        or else Has_Suffix (Clean_Path, Clean_Len, ".md")
      then
         return "text/plain;charset=utf-8";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".wasm") then
         return "application/wasm";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".svg") then
         return "image/svg+xml";
      elsif Has_Suffix (Clean_Path, Clean_Len, ".png") then
         return "image/png";
      else
         return "application/octet-stream";
      end if;
   end Detect_MIME_Type;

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
   is
      Pos : Positive := 1;

      procedure Put_Line_Metric (Name : String; Kind : String; Val : U64)
      with
         Pre  => Name'Length <= 40
           and then Kind'Length <= 10
           and then Out_Buf'First = 1
           and then Pos <= Out_Buf'Last,
         Post => Pos >= Pos'Old and then Pos <= Out_Buf'Last
      is
         Digits_Rev : Byte_Array (1 .. 20) := [others => Character'Pos ('0')];
         N          : U64 := Val;
         DCnt       : Natural := 0;

         procedure Put_Str (S : String)
         with
           Pre  => S'Length <= 48
             and then Out_Buf'First = 1
             and then Pos <= Out_Buf'Last,
           Post => (Pos = Pos'Old or else Pos = Pos'Old + S'Length)
             and then Pos <= Out_Buf'Last
         is
         begin
            if S'Length > Out_Buf'Last - Pos then
               return;
            end if;
            for K in S'Range loop
               pragma Loop_Invariant (Pos + S'Length <= Out_Buf'Last);
               Out_Buf (Pos + (K - S'First)) := Byte (Character'Pos (S (K)));
            end loop;
            Pos := Pos + S'Length;
         end Put_Str;
      begin
         if Out_Buf'Last - Pos < 128 then
            return;
         end if;
         Put_Str ("# TYPE ");
         Put_Str (Name);
         Put_Str (" ");
         Put_Str (Kind);
         pragma Assert (Pos <= Out_Buf'Last - 70);
         Out_Buf (Pos) := 10;
         Pos := Pos + 1;
         Put_Str (Name);
         Out_Buf (Pos) := Character'Pos (' ');
         Pos := Pos + 1;

         if N = 0 then
            Out_Buf (Pos) := Character'Pos ('0');
            Pos := Pos + 1;
         else
            while N > 0 loop
               pragma Loop_Invariant (DCnt <= 19);
               pragma Loop_Variant (Decreases => N);
               DCnt := DCnt + 1;
               Digits_Rev (DCnt) := Byte (Character'Pos ('0') + Natural (N mod 10));
               N := N / 10;
               exit when DCnt = 20;
            end loop;
            if DCnt <= Out_Buf'Last - Pos then
               for I in 1 .. DCnt loop
                  pragma Loop_Invariant (Pos + DCnt <= Out_Buf'Last);
                  Out_Buf (Pos + I - 1) := Digits_Rev (DCnt - I + 1);
               end loop;
               Pos := Pos + DCnt;
            end if;
         end if;
         if Pos < Out_Buf'Last then
            Out_Buf (Pos) := 10;
            Pos := Pos + 1;
         end if;
      end Put_Line_Metric;
   begin
      Out_Buf := [others => 0];
      Put_Line_Metric ("quic_packets_rx_total",       "counter", Packets_Rx);
      Put_Line_Metric ("quic_packets_tx_total",       "counter", Packets_Tx);
      Put_Line_Metric ("quic_handshakes_ok_total",    "counter", Handshakes_Ok);
      Put_Line_Metric ("quic_active_connections",     "gauge",   Active_Conns);
      Put_Line_Metric ("quic_retries_sent_total",     "counter", Retries_Sent);
      Put_Line_Metric ("quic_version_negs_total",     "counter", Version_Negs);
      Put_Line_Metric ("quic_stateless_resets_total", "counter", Stateless_Resets);
      Put_Line_Metric ("quic_replay_drops_total",     "counter", Replay_Drops);
      Put_Line_Metric ("quic_key_updates_total",      "counter", Key_Updates);
      Put_Line_Metric ("quic_pto_retransmits_total",  "counter", PTO_Retransmits);
      Put_Line_Metric ("quic_send_errors_total",      "counter", Send_Errors);
      Out_Len := (if Pos > 1 then Pos - 1 else 1);
   end Format_Prometheus_Metrics;

end Sparquic.HTTP3;
