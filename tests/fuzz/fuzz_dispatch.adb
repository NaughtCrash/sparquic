pragma Ada_2022;

with Sparquic;
with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.VarInt;
with Sparquic.Header;
with Sparquic.Frame;
with Sparquic.Packet_Number;
with Sparquic.X25519;
with Sparquic.ECDSA_P256;
with Sparquic.Crypto;
with Sparquic.TLS13;
with Sparquic.QPACK;
with Sparquic.HTTP3;

package body Fuzz_Dispatch is

   --  Shared static scratch storage so every fuzz iteration runs in O(1) stack.
   Scratch_Datagram  : Datagram_Buffer := [others => 0];
   Scratch_HS        : Byte_Array (1 .. Sparquic.TLS13.Max_Handshake_Buf) := [others => 0];
   Scratch_H3        : Byte_Array (1 .. Sparquic.HTTP3.H3_Max_Stream_Accum_Size) := [others => 0];
   Scratch_Huff      : Byte_Array (1 .. Sparquic.QPACK.Max_Field_Section_Size) := [others => 0];
   Scratch_Resp      : Datagram_Buffer := [others => 0];
   Scratch_Init_Body : Datagram_Buffer := [others => 0];
   Scratch_Body      : Datagram_Buffer := [others => 0];
   Scratch_Clean     : Byte_Array (1 .. 256) := [others => 0];
   Scratch_Dec       : Sparquic.QPACK.Decoded_Headers;
   Scratch_Req_Sum   : Sparquic.QPACK.Request_Header_Summary;
   Scratch_Fast      : Sparquic.HTTP3.H3_Fast_Request_Info;
   Scratch_Start     : Sparquic.HTTP3.H3_Request_Start_Info;
   Scratch_Settings  : Sparquic.HTTP3.H3_Settings;
   Scratch_Ctrl      : Sparquic.HTTP3.H3_Control_Events;

   Scratch_Client_Rnd  : Sparquic.TLS13.Random_Bytes := [others => 0];
   Scratch_Sess_ID     : Sparquic.TLS13.Session_ID_Bytes := [others => 0];
   Scratch_Sess_Len    : Sparquic.TLS13.Session_ID_Length := 0;
   Scratch_Hybrid : Sparquic.TLS13.Hybrid_Client_Share := [others => 0];
   Scratch_KEX         : Sparquic.TLS13.Key_Exchange_Group := Sparquic.TLS13.KEX_X25519;
   Scratch_X25519      : Sparquic.X25519.X25519_Key := [others => 0];
   Scratch_P256        : Sparquic.ECDSA_P256.P256_Public_Point := [others => 0];
   Scratch_Needs_HRR   : Boolean := False;
   Scratch_HRR_Group   : U16 := 0;
   Scratch_Params      : Sparquic.TLS13.Transport_Params;
   Scratch_AEAD        : Sparquic.Crypto.AEAD_Algorithm := Sparquic.Crypto.AEAD_AES_128_GCM;
   Scratch_Ed          : Boolean := False;
   Scratch_P2          : Boolean := False;
   Scratch_RSA         : Boolean := False;
   Scratch_SNI         : Sparquic.TLS13.SNI_Host_Bytes := [others => 0];
   Scratch_SNI_Len     : Sparquic.TLS13.SNI_Host_Length := 0;
   Scratch_OCSP        : Boolean := False;
   Scratch_Has_ALPN    : Boolean := False;
   Scratch_ALPN        : Sparquic.TLS13.Negotiated_ALPN := Sparquic.TLS13.ALPN_None;

   procedure Copy_In
     (Data_Ptr : System.Address;
      Len      : Natural;
      Dst      : out Byte_Array)
   is
      N : constant Natural := Natural'Min (Len, Dst'Length);
      Overlay : Byte_Array (1 .. N)
      with
        Import     => True,
        Address    => Data_Ptr,
        Convention => C;
   begin
      if N > 0 then
         Dst (Dst'First .. Dst'First + N - 1) := Overlay (1 .. N);
      end if;
   end Copy_In;

   procedure Run_Mode_0 (N : Natural) is
      Clamp_N  : constant Natural := Natural'Min (N, Max_Datagram_Size);
      L_Info   : Sparquic.Header.Long_Header_Info;
      S_Info   : Sparquic.Header.Short_Header_Info;
      Consumed : Natural := 0;
      Status   : Status_Code := Ok;
      DCID_Len : constant Sparquic.Header.CID_Length :=
        (if Clamp_N >= 1 then Natural (Scratch_Datagram (1) mod 21) else 8);
      Val      : Sparquic.VarInt.VarInt_Value := 0;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.VarInt.Decode (Scratch_Datagram, 1, Clamp_N, Val, Consumed, Status);
      pragma Assert (Status = Ok or else Consumed = 0);

      Sparquic.Header.Decode_Long_Header_Greased
        (Scratch_Datagram, 1, Clamp_N, L_Info, Consumed, Status);
      if Status = Ok then
         pragma Assert (Consumed in 1 .. Clamp_N);
      end if;

      Sparquic.Header.Decode_Short_Header_Greased
        (Scratch_Datagram, 1, Clamp_N, DCID_Len, S_Info, Consumed, Status);
      if Status = Ok then
         pragma Assert (Consumed = 1 + DCID_Len);
      end if;
   end Run_Mode_0;

   procedure Run_Mode_1 (N : Natural) is
      Clamp_N : constant Natural := Natural'Min (N, Max_Datagram_Size);
      Pos     : Positive := 1;
      Info    : Sparquic.Frame.Frame_Info;
      Cons    : Natural := 0;
      PErr    : U64 := 0;
      Status  : Status_Code := Ok;
      Steps   : Natural := 0;
   begin
      while Pos <= Clamp_N and then Steps < 256 loop
         Sparquic.Frame.Decode_Frame_Ex
           (Scratch_Datagram, Pos, Clamp_N, Info, Cons, PErr, Status);
         exit when Status /= Ok;
         pragma Assert (Cons >= 1 and then Pos + Cons - 1 <= Clamp_N);
         Pos := Pos + Cons;
         Steps := Steps + 1;
      end loop;
   end Run_Mode_1;

   procedure Run_Mode_2 (N : Natural) is
      Clamp_N     : constant Natural := Natural'Min (N, Max_Datagram_Size);
      Trunc       : U32 := 0;
      Status      : Status_Code := Ok;
      Largest     : U64 := 0;
      PN_Len      : Sparquic.Packet_Number.PN_Length := 1;
      Has_Largest : Boolean := False;
      Recons      : Sparquic.Packet_Number.Packet_Number_Value := 0;
   begin
      if Clamp_N < 10 then
         return;
      end if;
      PN_Len := 1 + Natural (Scratch_Datagram (1) and 16#03#);
      Has_Largest := (Scratch_Datagram (1) and 16#04#) /= 0;
      for I in 2 .. 9 loop
         Largest := (Largest mod (2**56)) * 256 + U64 (Scratch_Datagram (I));
      end loop;
      Largest := Largest and Protocol_Max_Packet_Number;

      if 9 + PN_Len <= Clamp_N then
         Sparquic.Packet_Number.Decode_PN_Truncated
           (Scratch_Datagram, 10, Clamp_N, PN_Len, Trunc, Status);
         if Status = Ok then
            Recons := Sparquic.Packet_Number.Reconstruct_PN
              (Largest, Has_Largest, Trunc, PN_Len);
            pragma Assert (Recons <= Protocol_Max_Packet_Number);
         end if;
      end if;
   end Run_Mode_2;

   procedure Run_Mode_3 (N : Natural) is
      Clamp_N  : constant Natural := Natural'Min (N, Sparquic.TLS13.Max_Handshake_Buf);
      Consumed : Natural := 0;
      Status   : Status_Code := Ok;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.TLS13.Decode_Transport_Params
        (Scratch_HS, 1, Clamp_N, Scratch_Params, Status);

      Sparquic.TLS13.Decode_Client_Hello_KEX
        (Buf              => Scratch_HS,
         Offset           => 1,
         Limit            => Clamp_N,
         Client_Random    => Scratch_Client_Rnd,
         Session_ID       => Scratch_Sess_ID,
         Session_ID_Len   => Scratch_Sess_Len,
         Selected_KEX     => Scratch_KEX,
         Client_X25519    => Scratch_X25519,
         Client_P256      => Scratch_P256,
         Client_Hybrid    => Scratch_Hybrid,
         Hybrid_Only      => True,
         Needs_HRR        => Scratch_Needs_HRR,
         HRR_Group        => Scratch_HRR_Group,
         Params           => Scratch_Params,
         Negotiated_AEAD  => Scratch_AEAD,
         Supports_Ed25519 => Scratch_Ed,
         Supports_P256    => Scratch_P2,
         Supports_RSA_PSS => Scratch_RSA,
         SNI_Host         => Scratch_SNI,
         SNI_Len          => Scratch_SNI_Len,
         Wants_OCSP       => Scratch_OCSP,
         Offered_ALPN     => Scratch_Has_ALPN,
         Matched_ALPN     => Scratch_ALPN,
         Consumed         => Consumed,
         Status           => Status);
      pragma Assert (Status = Ok or else Consumed = 0);
   end Run_Mode_3;

   procedure Run_Mode_4 (N : Natural) is
      Clamp_N : constant Natural := Natural'Min (N, Sparquic.QPACK.Max_Field_Section_Size);
      Out_Len : Natural := 0;
      Status  : Status_Code := Ok;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.QPACK.Decode_Huffman
        (Src     => Scratch_H3 (1 .. Clamp_N),
         Dst     => Scratch_Huff,
         Out_Len => Out_Len,
         Status  => Status);
      pragma Assert (Status = Ok or else Out_Len = 0);
   end Run_Mode_4;

   procedure Run_Mode_5 (N : Natural) is
      Clamp_N       : constant Natural := Natural'Min (N, Sparquic.HTTP3.H3_Max_Stream_Accum_Size);
      Path_Too_Long : Boolean := False;
      Status        : Status_Code := Ok;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.QPACK.Decode_Field_Section
        (Buf    => Scratch_H3 (1 .. Clamp_N),
         Result => Scratch_Dec,
         Status => Status);
      Sparquic.QPACK.Decode_Request_Field_Section_Ex
        (Buf           => Scratch_H3 (1 .. Clamp_N),
         Result        => Scratch_Req_Sum,
         Path_Too_Long => Path_Too_Long,
         Status        => Status);
      if Status = Ok then
         pragma Assert (not Path_Too_Long);
         pragma Assert (Scratch_Req_Sum.Path_Len <= Sparquic.QPACK.Max_Path_Len);
      end if;
   end Run_Mode_5;

   procedure Run_Mode_6 (N : Natural) is
      Clamp_N  : constant Natural := Natural'Min (N, Sparquic.HTTP3.H3_Max_Stream_Accum_Size);
      Prio     : Sparquic.HTTP3.H3_Priority := Sparquic.HTTP3.Default_H3_Priority;
      Resp_Len : Natural := 0;
      Handled  : Boolean := False;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.HTTP3.Inspect_H3_Request_Fast
        (Req_Bytes => Scratch_H3 (1 .. Clamp_N),
         Info      => Scratch_Fast,
         Init_Body => Scratch_Init_Body);
      Sparquic.HTTP3.Inspect_H3_Request_Start
        (Req_Bytes => Scratch_H3 (1 .. Clamp_N),
         Info      => Scratch_Start);
      Sparquic.HTTP3.Handle_H3_Request
        (Req_Bytes => Scratch_H3 (1 .. Clamp_N),
         Prio_Out  => Prio,
         Resp_Buf  => Scratch_Resp,
         Resp_Len  => Resp_Len,
         Handled   => Handled);
      pragma Assert ((if Handled then Resp_Len in 4 .. Scratch_Resp'Length else Resp_Len = 0));
   end Run_Mode_6;

   procedure Run_Mode_7 (N : Natural) is
      Clamp_N      : constant Natural := Natural'Min (N, Sparquic.HTTP3.H3_Max_Stream_Accum_Size);
      Rem_Data     : U64 := (if Clamp_N >= 2 then U64 (Scratch_H3 (1)) else 0);
      Pos          : Positive := 1;
      Step         : Natural;
      Body_Len     : Natural := 0;
      Consumed     : Natural := 0;
      Proto_Error  : U64 := 0;
      Saw_Trailers : Boolean := False;
      Declared_Add : U64 := 0;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      --  Full chunk decode first
      Sparquic.HTTP3.Parse_H3_Body_Chunk_Incremental
        (Chunk_Bytes  => Scratch_H3 (1 .. Clamp_N),
         Rem_Data     => Rem_Data,
         Body_Out     => Scratch_Body,
         Body_Len     => Body_Len,
         Consumed     => Consumed,
         Proto_Error  => Proto_Error,
         Saw_Trailers => Saw_Trailers,
         Declared_Add => Declared_Add);

      --  Incremental multi-slice streaming simulation (small & varied slices)
      Rem_Data := 0;
      Saw_Trailers := False;
      while Pos <= Clamp_N loop
         Step := 1 + Natural (Scratch_H3 (Pos) mod 19);
         if Pos + Step - 1 > Clamp_N then
            Step := Clamp_N - Pos + 1;
         end if;
         declare
            Slice : Byte_Array (1 .. Step);
         begin
            Slice (1 .. Step) := Scratch_H3 (Pos .. Pos + Step - 1);
            Sparquic.HTTP3.Parse_H3_Body_Chunk_Incremental
              (Chunk_Bytes  => Slice,
               Rem_Data     => Rem_Data,
               Body_Out     => Scratch_Body,
               Body_Len     => Body_Len,
               Consumed     => Consumed,
               Proto_Error  => Proto_Error,
               Saw_Trailers => Saw_Trailers,
               Declared_Add => Declared_Add);
            exit when Proto_Error /= 0 or else Consumed = 0;
            pragma Assert (Consumed <= Step);
            Pos := Pos + Consumed;
         end;
      end loop;
   end Run_Mode_7;

   procedure Run_Mode_8 (N : Natural) is
      Clamp_N       : constant Natural := Natural'Min (N, Sparquic.HTTP3.H3_Max_Stream_Accum_Size);
      Status        : Status_Code := Ok;
      Seen_Settings : Boolean := False;
      Consumed      : Natural := 0;
      Pos           : Positive := 1;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.HTTP3.Decode_Settings_Payload
        (Payload  => Scratch_H3 (1 .. Clamp_N),
         Offset   => 1,
         Last     => Clamp_N,
         Settings => Scratch_Settings,
         Status   => Status);

      --  Incremental control-stream frame parser loop
      while Pos <= Clamp_N loop
         declare
            Rem_Len : constant Natural := Clamp_N - Pos + 1;
            Slice   : Byte_Array (1 .. Rem_Len);
         begin
            Slice (1 .. Rem_Len) := Scratch_H3 (Pos .. Clamp_N);
            Sparquic.HTTP3.Process_Control_Stream_Incremental
              (Buf           => Slice,
               Seen_Settings => Seen_Settings,
               Events        => Scratch_Ctrl,
               Consumed      => Consumed);
            exit when Scratch_Ctrl.Error_Code /= 0 or else Consumed = 0;
            Pos := Pos + Consumed;
         end;
      end loop;
   end Run_Mode_8;

   procedure Run_Mode_9 (N : Natural) is
      Clamp_N   : constant Natural := Natural'Min (N, Max_Datagram_Size);
      Clean_Len : Natural := 0;
      Safe      : Boolean := False;
   begin
      if Clamp_N = 0 then
         return;
      end if;
      Sparquic.HTTP3.Sanitize_Static_Path
        (Raw_Path   => Scratch_Datagram,
         Raw_Len    => Clamp_N,
         Clean_Path => Scratch_Clean,
         Clean_Len  => Clean_Len,
         Safe       => Safe);
      if Safe then
         pragma Assert (Clean_Len in 1 .. 128);
         pragma Assert (Scratch_Clean (1) /= Character'Pos ('/'));
         pragma Assert (Scratch_Clean (1) /= Character'Pos ('.'));
         pragma Assert (Scratch_Clean (Clean_Len) /= Character'Pos ('/'));
         for I in 1 .. Clean_Len loop
            pragma Assert (Scratch_Clean (I) >= 32 and then Scratch_Clean (I) < 127);
            pragma Assert (Scratch_Clean (I) /= Character'Pos ('\'));
            if I < Clean_Len and then Scratch_Clean (I) = Character'Pos ('/') then
               pragma Assert (Scratch_Clean (I + 1) /= Character'Pos ('/'));
               pragma Assert (Scratch_Clean (I + 1) /= Character'Pos ('.'));
            end if;
         end loop;
      else
         pragma Assert (Clean_Len = 0);
      end if;
   end Run_Mode_9;

   procedure Fuzz_Dispatch_Input
     (Mode     : Interfaces.C.int;
      Data_Ptr : System.Address;
      Len      : Interfaces.C.int)
   is
      use type Interfaces.C.int;
      N : constant Natural := (if Len > 0 then Natural (Len) else 0);
   begin
      if N = 0 then
         return;
      end if;
      case Mode is
         when 0 =>
            Copy_In (Data_Ptr, N, Scratch_Datagram);
            Run_Mode_0 (N);
         when 1 =>
            Copy_In (Data_Ptr, N, Scratch_Datagram);
            Run_Mode_1 (N);
         when 2 =>
            Copy_In (Data_Ptr, N, Scratch_Datagram);
            Run_Mode_2 (N);
         when 3 =>
            Copy_In (Data_Ptr, N, Scratch_HS);
            Run_Mode_3 (N);
         when 4 =>
            Copy_In (Data_Ptr, N, Scratch_H3);
            Run_Mode_4 (N);
         when 5 =>
            Copy_In (Data_Ptr, N, Scratch_H3);
            Run_Mode_5 (N);
         when 6 =>
            Copy_In (Data_Ptr, N, Scratch_H3);
            Run_Mode_6 (N);
         when 7 =>
            Copy_In (Data_Ptr, N, Scratch_H3);
            Run_Mode_7 (N);
         when 8 =>
            Copy_In (Data_Ptr, N, Scratch_H3);
            Run_Mode_8 (N);
         when 9 =>
            Copy_In (Data_Ptr, N, Scratch_Datagram);
            Run_Mode_9 (N);
         when others =>
            null;
      end case;
   end Fuzz_Dispatch_Input;

end Fuzz_Dispatch;
