pragma SPARK_Mode (On);

package body Sparquic.Transport is

   function Pack_IP_Bytes (Addr : IP_Address) return Addr16_Bytes is
      Res : Addr16_Bytes := [others => 0];
   begin
      if Addr.Family = IPv4 then
         for I in 1 .. 4 loop
            pragma Loop_Invariant
              ((for all J in 1 .. I - 1 => Res (J) = Addr.V4 (J))
               and then (for all J in 5 .. 16 => Res (J) = 0));
            Res (I) := Addr.V4 (I);
         end loop;
      else
         for I in 1 .. 16 loop
            pragma Loop_Invariant
              (for all J in 1 .. I - 1 => Res (J) = Addr.V6 (J));
            Res (I) := Addr.V6 (I);
         end loop;
      end if;
      return Res;
   end Pack_IP_Bytes;

   function Unpack_IP_Bytes
     (Is_V6  : Boolean;
      Addr16 : Addr16_Bytes) return IP_Address
   is
   begin
      if not Is_V6 then
         return
           (Family => IPv4,
            V4     => [Addr16 (1), Addr16 (2), Addr16 (3), Addr16 (4)]);
      else
         declare
            V6 : IPv6_Address := [others => 0];
         begin
            for I in 1 .. 16 loop
               pragma Loop_Invariant
                 (for all J in 1 .. I - 1 => V6 (J) = Addr16 (J));
               V6 (I) := Addr16 (I);
            end loop;
            return (Family => IPv6, V6 => V6);
         end;
      end if;
   end Unpack_IP_Bytes;

   procedure Lemma_SNI_Count_Monotonic (A : Natural; B : Natural) with
     Ghost,
     Global             => null,
     Subprogram_Variant => (Decreases => B),
     Pre                => A <= B and then B <= FFI_Arg_Count,
     Post               => Spec_SNI_Count (A) <= Spec_SNI_Count (B)
   is
   begin
      if A < B then
         Lemma_SNI_Count_Monotonic (A, B - 1);
      end if;
   end Lemma_SNI_Count_Monotonic;

   function Arg_Equals
     (Idx    : Positive;
      Target : String) return Boolean
   with
     Global => null,
     Pre    => Target'First = 1 and then Target'Length <= Max_CLI_Arg_Len,
     Post   => Arg_Equals'Result = CLI_Arg_Matches_Spec (Idx, Target)
   is
      Buf   : CLI_Arg_Buffer;
      Len   : CLI_Arg_Len_Type;
      Trunc : Boolean;
   begin
      FFI_Get_Arg (Idx, Buf, Len, Trunc);
      if Trunc or else Len /= Target'Length then
         return False;
      end if;
      for K in 1 .. Target'Length loop
         pragma Loop_Invariant
           (for all J in 1 .. K - 1 => Buf (J) = Target (J));
         if Buf (K) /= Target (K) then
            return False;
         end if;
      end loop;
      return True;
   end Arg_Equals;

   function Has_CLI_Flag (Flag : String) return Boolean with
     Global => null,
     Pre    => Flag'First = 1 and then Flag'Length <= Max_CLI_Arg_Len,
     Post   => Has_CLI_Flag'Result = CLI_Flag_Present_Spec (Flag)
   is
      N : constant Natural := FFI_Arg_Count;
   begin
      for I in 1 .. N loop
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 => not CLI_Arg_Matches_Spec (J, Flag));
         if Arg_Equals (I, Flag) then
            pragma Assert (CLI_Arg_Matches_Spec (I, Flag));
            return True;
         end if;
      end loop;
      return False;
   end Has_CLI_Flag;

   procedure Find_Flag_Value
     (Flag       : String;
      Val_Buf    : out CLI_Arg_Buffer;
      Val_Len    : out CLI_Arg_Len_Type;
      Found_Flag : out Boolean;
      Valid_Val  : out Boolean)
   with
     Global => null,
     Pre    => Flag'First = 1 and then Flag'Length <= Max_CLI_Arg_Len,
     Always_Terminates,
     Post   => Found_Flag = CLI_Flag_Present_Spec (Flag)
       and then (if not Found_Flag then Val_Len = 0 and then not Valid_Val)
   is
      N     : constant Natural := FFI_Arg_Count;
      Trunc : Boolean;
   begin
      Val_Buf    := [others => ' '];
      Val_Len    := 0;
      Found_Flag := False;
      Valid_Val  := False;
      for I in 1 .. N loop
         pragma Loop_Invariant
           (not Found_Flag
            and then Val_Len = 0
            and then not Valid_Val
            and then (for all J in 1 .. I - 1 => not CLI_Arg_Matches_Spec (J, Flag)));
         if Arg_Equals (I, Flag) then
            pragma Assert (CLI_Arg_Matches_Spec (I, Flag));
            Found_Flag := True;
            if I < N then
               FFI_Get_Arg (I + 1, Val_Buf, Val_Len, Trunc);
               Valid_Val := not Trunc;
            end if;
            return;
         end if;
      end loop;
   end Find_Flag_Value;

   procedure Bind
     (Addr   : IP_Address;
      Port   : Port_Number;
      Status : out Status_Code)
   is
   begin
      FFI_Bind
        (Is_V6      => Addr.Family = IPv6,
         Addr16     => Pack_IP_Bytes (Addr),
         Port       => Port,
         Reuse_Port => CLI_Reuse_Port,
         Status     => Status);
   end Bind;

   function Has_Kernel_Reuseport_LB return Boolean is
   begin
      return FFI_Has_Reuseport_LB;
   end Has_Kernel_Reuseport_LB;

   procedure Bind_Server_Workers
     (Addr        : IP_Address;
      Port        : Port_Number;
      Num_Workers : Positive;
      Status      : out Status_Code)
   is
   begin
      FFI_Bind_Workers
        (Num_Workers => Num_Workers,
         Is_V6       => Addr.Family = IPv6,
         Addr16      => Pack_IP_Bytes (Addr),
         Port        => Port,
         Status      => Status);
   end Bind_Server_Workers;

   procedure Activate_Worker_Socket (Worker_ID : Positive) is
   begin
      FFI_Activate_Worker (Worker_ID);
   end Activate_Worker_Socket;

   procedure Park_Worker
     (Worker_ID  : Positive;
      Timeout_Ms : Integer)
   is
   begin
      FFI_Park_Worker (Worker_ID, Timeout_Ms);
   end Park_Worker;

   procedure Unpark_Worker (Worker_ID : Positive) is
   begin
      FFI_Unpark_Worker (Worker_ID);
   end Unpark_Worker;

   procedure CPU_Relax is
   begin
      FFI_CPU_Relax;
   end CPU_Relax;

   procedure Open_Client
     (Family : Address_Family;
      Status : out Status_Code)
   is
   begin
      if Family = IPv6 then
         Bind (Any_V6_Addr, 0, Status);
      else
         Bind (Any_V4_Addr, 0, Status);
      end if;
   end Open_Client;

   procedure Send_To_ECN
     (Dest   : Endpoint;
      Data   : Datagram;
      Tx_ECN : ECN_Codepoint;
      Status : out Status_Code)
   is
   begin
      FFI_Send_ECN
        (Is_V6   => Dest.Addr.Family = IPv6,
         Addr16  => Pack_IP_Bytes (Dest.Addr),
         Port    => Dest.Port,
         Data    => Data.Data,
         Len     => Data.Length,
         Raw_ECN => Encode_ECN (Tx_ECN),
         Status  => Status);
   end Send_To_ECN;

   procedure Send_To
     (Dest   : Endpoint;
      Data   : Datagram;
      Status : out Status_Code)
   is
   begin
      Send_To_ECN (Dest, Data, ECN_Not_ECT, Status);
   end Send_To;

   procedure Send_Batch_ECN
     (Items  : TX_Batch_Array;
      Count  : TX_Batch_Count;
      Status : out Status_Code)
   is
   begin
      FFI_Send_Batch_ECN (Items, Count, Status);
   end Send_Batch_ECN;

   procedure Receive_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   is
   begin
      FFI_Recv_Batch_ECN (Items, Count, Status);
   end Receive_Batch_ECN;

   procedure Receive_Nonblock_ECN
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Out_ECN    : out ECN_Codepoint;
      Status     : out Status_Code)
   is
      Is_V6   : Boolean;
      Addr16  : Addr16_Bytes;
      Port    : Port_Number;
      Out_Len : Datagram_Length;
      Raw_ECN : Raw_ECN_Bits;
   begin
      From    := Null_Endpoint;
      Out_ECN := ECN_Not_ECT;

      FFI_Recv_ECN
        (Is_V6      => Is_V6,
         Addr16     => Addr16,
         Port       => Port,
         Data       => Data.Data,
         Out_Len    => Out_Len,
         Raw_ECN    => Raw_ECN,
         Got_Packet => Got_Packet,
         Status     => Status);

      if Got_Packet and then Status = Ok then
         Data.Length := Out_Len;
         From        := (Addr => Unpack_IP_Bytes (Is_V6, Addr16), Port => Port);
         Out_ECN     := Decode_ECN (Raw_ECN);
      else
         Got_Packet  := False;
         Data.Length := 0;
      end if;
   end Receive_Nonblock_ECN;

   procedure Receive_Nonblock
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Status     : out Status_Code)
   is
      Dummy_ECN : ECN_Codepoint;
   begin
      Receive_Nonblock_ECN (From, Data, Got_Packet, Dummy_ECN, Status);
   end Receive_Nonblock;

   procedure Wait_Readable
     (Timeout_Ms : Natural;
      Readable   : out Boolean;
      Status     : out Status_Code)
   is
   begin
      FFI_Wait_Readable (Timeout_Ms, Readable, Status);
   end Wait_Readable;

   procedure Receive_From
     (From       : out Endpoint;
      Data       : out Datagram;
      Timeout_Ms : Positive;
      Status     : out Status_Code)
   is
      Ready : Boolean;
      Got   : Boolean;
      St    : Status_Code;
   begin
      Receive_Nonblock (From, Data, Got, St);
      if St = Closed then
         From        := Null_Endpoint;
         Data.Length := 0;
         Status      := Closed;
         return;
      end if;
      if Got and then St = Ok then
         Status := Ok;
         return;
      end if;

      Wait_Readable (Timeout_Ms, Ready, St);
      if St = Closed then
         From        := Null_Endpoint;
         Data.Length := 0;
         Status      := Closed;
         return;
      end if;
      if not Ready then
         From        := Null_Endpoint;
         Data.Length := 0;
         Status      := Timeout;
         return;
      end if;

      Receive_Nonblock (From, Data, Got, St);
      if Got and then St = Ok then
         Status := Ok;
      elsif St = Closed then
         From        := Null_Endpoint;
         Data.Length := 0;
         Status      := Closed;
      else
         From        := Null_Endpoint;
         Data.Length := 0;
         Status      := Timeout;
      end if;
   end Receive_From;

   procedure Close is
   begin
      FFI_Close;
   end Close;

   function CLI_Reuse_Port return Boolean is
   begin
      return Has_CLI_Flag (Flag_Reuse_Port);
   end CLI_Reuse_Port;

   function CLI_Workers return Positive is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
      V          : Natural := 0;
   begin
      Find_Flag_Value (Flag_Workers, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         for K in 1 .. Val_Len loop
            pragma Loop_Invariant (V <= 1_010);
            if Val_Buf (K) in '0' .. '9' then
               if V <= 100 then
                  V := V * 10 + (Character'Pos (Val_Buf (K)) - Character'Pos ('0'));
               end if;
            else
               return 1;
            end if;
         end loop;
         if V in 1 .. 4 then
            return V;
         elsif V > 4 then
            return 4;
         end if;
      end if;
      return 1;
   end CLI_Workers;

   function CLI_Use_IPv6 return Boolean is
   begin
      return Has_CLI_Flag (Flag_IPv6);
   end CLI_Use_IPv6;

   function CLI_Require_Hybrid_KEX return Boolean is
     (Has_CLI_Flag (Flag_Require_Hybrid_KEX));

   function CLI_Force_Retry return Boolean is
   begin
      return Has_CLI_Flag (Flag_Retry);
   end CLI_Force_Retry;

   function CLI_Use_P256 return Boolean is
   begin
      return Has_CLI_Flag (Flag_P256);
   end CLI_Use_P256;

   function CLI_Dev_Cert return Boolean is
   begin
      return Has_CLI_Flag (Flag_Dev_Cert);
   end CLI_Dev_Cert;

   function CLI_Has_Cert return Boolean is
   begin
      return Has_CLI_Flag (Flag_Cert);
   end CLI_Has_Cert;

   function CLI_Has_Key return Boolean is
   begin
      return Has_CLI_Flag (Flag_Key);
   end CLI_Has_Key;

   function CLI_Has_Client_CA return Boolean is
   begin
      return Has_CLI_Flag (Flag_MTLS_CA);
   end CLI_Has_Client_CA;

   function CLI_Has_OCSP return Boolean is
   begin
      return Has_CLI_Flag (Flag_OCSP);
   end CLI_Has_OCSP;

   function CLI_SNI_Count return Natural is
      N     : constant Natural := FFI_Arg_Count;
      Count : Natural := 0;
   begin
      for I in 1 .. N loop
         pragma Loop_Invariant (Count = Spec_SNI_Count (I - 1));
         if Arg_Equals (I, Flag_SNI) then
            Count := Count + 1;
         end if;
      end loop;
      return Count;
   end CLI_SNI_Count;

   function CLI_Has_Client_CA_Flag return Boolean is
   begin
      return Has_CLI_Flag (Flag_Client_CA);
   end CLI_Has_Client_CA_Flag;

   function CLI_Has_Bind return Boolean is
   begin
      return Has_CLI_Flag (Flag_Bind);
   end CLI_Has_Bind;

   function CLI_Has_Port return Boolean is
   begin
      return Has_CLI_Flag (Flag_Port);
   end CLI_Has_Port;

   procedure Set_Process_Failure is
   begin
      FFI_Set_Exit_Failure;
   end Set_Process_Failure;

   procedure OS_Exit (Code : Natural) is
   begin
      FFI_OS_Exit (Code);
   end OS_Exit;

   procedure Log_Server_Line (Msg : String) is
   begin
      FFI_Log_Line (Msg);
   end Log_Server_Line;

   procedure Load_Client_CA_Or_Pinned
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Find_Flag_Value (Flag_Client_CA, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Cert_Path (Val_Buf (1 .. Val_Len), Buf, Length, Loaded);
      end if;
   end Load_Client_CA_Or_Pinned;

   procedure CLI_Expected_Host
     (Buf      : out Byte_Array;
      Length   : out Natural;
      Has_Host : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf      := [others => 0];
      Length   := 0;
      Has_Host := False;
      Find_Flag_Value (Flag_Host, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len in 1 .. 255 then
         for K in 1 .. Val_Len loop
            Buf (K) := Byte (Character'Pos (Val_Buf (K)));
         end loop;
         Length   := Val_Len;
         Has_Host := True;
      end if;
   end CLI_Expected_Host;

   procedure Parse_IPv4
     (S    : String;
      Addr : out IP_Address;
      Ok   : out Boolean)
   with
     Global => null,
     Pre    => S'Last < Positive'Last and then not Addr'Constrained
   is
      Parts : IPv4_Address := [0, 0, 0, 0];
      Idx   : Positive range 1 .. 4 := 1;
      Val   : Natural range 0 .. 255 := 0;
      Digit : Boolean := False;
   begin
      Addr := Any_V4_Addr;
      Ok   := False;
      if S'Length = 0 then
         return;
      end if;
      for Pos in S'First .. S'Last loop
         if S (Pos) in '0' .. '9' then
            declare
               D : constant Natural :=
                 Character'Pos (S (Pos)) - Character'Pos ('0');
            begin
               if Val > (255 - D) / 10 then
                  return;
               end if;
               Val   := Val * 10 + D;
               Digit := True;
            end;
         elsif S (Pos) = '.' and then Digit and then Idx < 4 then
            Parts (Idx) := Byte (Val);
            Idx   := Idx + 1;
            Val   := 0;
            Digit := False;
         else
            return;
         end if;
      end loop;
      if Idx = 4 and then Digit then
         Parts (4) := Byte (Val);
         Addr      := (Family => IPv4, V4 => Parts);
         Ok        := True;
      end if;
   end Parse_IPv4;

   procedure Parse_U64_Bounded
     (S       : String;
      Min_Val : U64;
      Max_Val : U64;
      Result  : out U64;
      Ok      : out Boolean)
   with
     Global => null,
     Pre    => S'Last < Positive'Last and then Min_Val <= Max_Val,
     Post   => (if Ok then Result in Min_Val .. Max_Val)
   is
      Acc : U64 := 0;
   begin
      Result := Min_Val;
      Ok     := False;
      if S'Length = 0 then
         return;
      end if;
      for Pos in S'First .. S'Last loop
         pragma Loop_Invariant (Acc <= Max_Val);
         if S (Pos) in '0' .. '9' then
            declare
               D : constant U64 :=
                 U64 (Character'Pos (S (Pos)) - Character'Pos ('0'));
            begin
               if Max_Val < D or else Acc > (Max_Val - D) / 10 then
                  return;
               end if;
               Acc := Acc * 10 + D;
            end;
         else
            return;
         end if;
      end loop;
      if Acc >= Min_Val then
         Result := Acc;
         Ok     := True;
      end if;
   end Parse_U64_Bounded;

   procedure CLI_Bind_Config
     (Addr : out IP_Address;
      Port : out Port_Number)
   is
      N            : constant Natural := FFI_Arg_Count;
      Default_Addr : constant IP_Address :=
        (if CLI_Use_IPv6 then Loopback_V6_Addr else Loopback_V4_Addr);
      V_Buf : CLI_Arg_Buffer;
      V_Len : CLI_Arg_Len_Type;
      Trunc : Boolean;
      P4    : IP_Address;
      Valid : Boolean;
      P_Val : U64;
   begin
      Addr := Default_Addr;
      Port := Default_Server_Port;
      if N >= 2 then
         for I in 1 .. N - 1 loop
            pragma Loop_Invariant
              ((if not CLI_Flag_Present_Spec (Flag_Bind) then Addr = Default_Addr)
               and then (if not CLI_Flag_Present_Spec (Flag_Port) then Port = Default_Server_Port));
            if Arg_Equals (I, Flag_Bind) then
               pragma Assert (CLI_Arg_Matches_Spec (I, Flag_Bind));
               pragma Assert (CLI_Flag_Present_Spec (Flag_Bind));
               FFI_Get_Arg (I + 1, V_Buf, V_Len, Trunc);
               if not Trunc and then V_Len > 0 then
                  if V_Len = 2 and then V_Buf (1 .. 2) = "::" then
                     Addr := Any_V6_Addr;
                  elsif V_Len = 3 and then V_Buf (1 .. 3) = "::1" then
                     Addr := Loopback_V6_Addr;
                  else
                     Parse_IPv4 (V_Buf (1 .. V_Len), P4, Valid);
                     if Valid then
                        Addr := P4;
                     end if;
                  end if;
               end if;
            elsif Arg_Equals (I, Flag_Port) then
               pragma Assert (CLI_Arg_Matches_Spec (I, Flag_Port));
               pragma Assert (CLI_Flag_Present_Spec (Flag_Port));
               FFI_Get_Arg (I + 1, V_Buf, V_Len, Trunc);
               if not Trunc and then V_Len > 0 then
                  Parse_U64_Bounded
                    (V_Buf (1 .. V_Len), 0, U64 (Port_Number'Last), P_Val, Valid);
                  if Valid then
                     Port := Port_Number (P_Val);
                  else
                     Port := Default_Server_Port;
                  end if;
               else
                  Port := Default_Server_Port;
               end if;
            end if;
         end loop;
      end if;
   end CLI_Bind_Config;

   function Is_ASCII_Blank (Ch : Character) return Boolean is
     (Ch = ' ' or else Ch = ASCII.HT or else Ch = ASCII.CR);

   procedure Trim_Bounds
     (Buf      : Cfg_Line_Buffer;
      First_In : Positive;
      Last_In  : Natural;
      Out_F    : out Positive;
      Out_L    : out Natural)
   with
     Global => null,
     Pre    => First_In <= Max_Cfg_Line_Len + 1
       and then Last_In <= Max_Cfg_Line_Len,
     Post   => (if Out_F <= Out_L then
                  Out_F >= First_In
                  and then Out_L <= Last_In
                  and then Out_L <= Max_Cfg_Line_Len)
   is
      F : Positive;
      L : Positive;
   begin
      if First_In > Last_In then
         Out_F := 1;
         Out_L := 0;
         return;
      end if;
      F := First_In;
      while F <= Last_In and then Is_ASCII_Blank (Buf (F)) loop
         pragma Loop_Invariant (F in First_In .. Last_In);
         pragma Loop_Variant (Increases => F);
         if F = Last_In then
            Out_F := 1;
            Out_L := 0;
            return;
         end if;
         F := F + 1;
      end loop;
      L := Last_In;
      while L > F and then Is_ASCII_Blank (Buf (L)) loop
         pragma Loop_Invariant (L in F + 1 .. Last_In);
         pragma Loop_Variant (Decreases => L);
         L := L - 1;
      end loop;
      Out_F := F;
      Out_L := L;
   end Trim_Bounds;

   procedure Apply_Config_Pair
     (Key      : String;
      Val      : String;
      New_Cfg  : in out Server_App_Config;
      New_Bind : in out IP_Address;
      Saw_Bind : in out Boolean;
      Saw_Port : in out Boolean;
      Pair_Ok  : out Boolean)
   with
     Global => null,
     Pre    => Key'Last < Positive'Last
       and then Val'Last < Positive'Last
       and then not New_Bind'Constrained,
     Post   => (if not Saw_Bind then New_Bind = New_Bind'Old)
   is
      Parsed_U64 : U64;
      P4         : IP_Address;
      V_Ok       : Boolean;
   begin
      Pair_Ok := True;
      if Key = "bind_ip" then
         if Val = "::" then
            New_Bind := Any_V6_Addr;
            Saw_Bind := True;
         elsif Val = "::1" then
            New_Bind := Loopback_V6_Addr;
            Saw_Bind := True;
         else
            Parse_IPv4 (Val, P4, V_Ok);
            if V_Ok then
               New_Bind := P4;
               Saw_Bind := True;
            else
               Pair_Ok := False;
            end if;
         end if;
      elsif Key = "bind_port" then
         Parse_U64_Bounded (Val, 0, U64 (Port_Number'Last), Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Bind_Port := Port_Number (Parsed_U64);
            Saw_Port := True;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "max_connections" then
         Parse_U64_Bounded (Val, 1, U64 (Positive'Last), Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Soft_Max_Connections := Positive (Parsed_U64);
         else
            Pair_Ok := False;
         end if;
      elsif Key = "idle_timeout_ms" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Idle_Timeout_Ms := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "drain_period_ms" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Drain_Period_Ms := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "socket_poll_timeout_ms" then
         Parse_U64_Bounded (Val, 0, U64 (Natural'Last), Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Socket_Poll_Timeout_Ms := Natural (Parsed_U64);
         else
            Pair_Ok := False;
         end if;
      elsif Key = "max_handshake_retries" then
         Parse_U64_Bounded (Val, 0, U64 (Natural'Last), Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Max_Handshake_Retries := Natural (Parsed_U64);
         else
            Pair_Ok := False;
         end if;
      elsif Key = "retry_hs_threshold" then
         Parse_U64_Bounded (Val, 0, U64 (Natural'Last), Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Retry_HS_Threshold := Natural (Parsed_U64);
         else
            Pair_Ok := False;
         end if;
      elsif Key = "initial_max_data" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Initial_Max_Data := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "initial_max_stream_data" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Initial_Max_Stream_Data := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "initial_max_streams_bidi" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Initial_Max_Streams_Bidi := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "initial_max_streams_uni" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Initial_Max_Streams_Uni := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "max_udp_payload_size" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Max_UDP_Payload_Size := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "ack_delay_exponent" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Ack_Delay_Exponent := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "max_ack_delay_ms" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Max_Ack_Delay_Ms := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      elsif Key = "active_cid_limit" then
         Parse_U64_Bounded (Val, 0, U64'Last, Parsed_U64, V_Ok);
         if V_Ok then
            New_Cfg.Active_CID_Limit := Parsed_U64;
         else
            Pair_Ok := False;
         end if;
      else
         Pair_Ok := False;
      end if;
   end Apply_Config_Pair;

   procedure Load_Server_App_Config
     (Cfg       : in out Server_App_Config;
      Bind_Addr : in out IP_Address;
      Has_Bind  : out Boolean;
      Has_Port  : out Boolean;
      Loaded    : out Boolean;
      Ok        : out Boolean)
   is
      Path_Buf   : CLI_Arg_Buffer;
      Path_Len   : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Path : Boolean;
      Opened     : Boolean;
      Line_Buf   : Cfg_Line_Buffer;
      Line_Len   : Cfg_Line_Len_Type;
      EOF        : Boolean;
      Overflow   : Boolean;
      New_Cfg    : Server_App_Config := Default_Server_App_Config;
      New_Bind   : IP_Address        := Bind_Addr;
      Saw_Bind   : Boolean           := False;
      Saw_Port   : Boolean           := False;
      Parse_Ok   : Boolean           := True;
      Saw_EOF    : Boolean           := False;
      Max_Lines  : constant          := 4_096;
   begin
      Has_Bind := False;
      Has_Port := False;
      Loaded   := False;
      Ok       := True;

      Find_Flag_Value (Flag_Config, Path_Buf, Path_Len, Found_Flag, Valid_Path);
      if not Found_Flag then
         return;
      end if;

      Loaded := True;
      if not Valid_Path or else Path_Len = 0 then
         Ok := False;
         return;
      end if;

      FFI_Open_Config_File (Path_Buf (1 .. Path_Len), Opened);
      if not Opened then
         Ok := False;
         return;
      end if;

      for Line_Num in 1 .. Max_Lines loop
         FFI_Read_Config_Line (Line_Buf, Line_Len, EOF, Overflow);
         if EOF then
            Saw_EOF := True;
            exit;
         end if;
         if Overflow then
            Parse_Ok := False;
            exit;
         end if;

         declare
            LF     : Positive;
            LL     : Natural;
            Eq_Pos : Natural := 0;
         begin
            Trim_Bounds (Line_Buf, 1, Line_Len, LF, LL);
            if LF <= LL
              and then Line_Buf (LF) /= '#'
              and then Line_Buf (LF) /= '!'
            then
               for K in LF .. LL loop
                  if Line_Buf (K) = '=' then
                     Eq_Pos := K;
                     exit;
                  end if;
               end loop;

               if Eq_Pos <= LF or else Eq_Pos >= LL then
                  Parse_Ok := False;
               else
                  declare
                     KF      : Positive;
                     KL      : Natural;
                     VF      : Positive;
                     VL      : Natural;
                     Pair_Ok : Boolean;
                  begin
                     Trim_Bounds (Line_Buf, LF, Eq_Pos - 1, KF, KL);
                     Trim_Bounds (Line_Buf, Eq_Pos + 1, LL, VF, VL);
                     if KF > KL or else VF > VL then
                        Parse_Ok := False;
                     else
                        Apply_Config_Pair
                          (Key      => Line_Buf (KF .. KL),
                           Val      => Line_Buf (VF .. VL),
                           New_Cfg  => New_Cfg,
                           New_Bind => New_Bind,
                           Saw_Bind => Saw_Bind,
                           Saw_Port => Saw_Port,
                           Pair_Ok  => Pair_Ok);
                        if not Pair_Ok then
                           Parse_Ok := False;
                        end if;
                     end if;
                  end;
               end if;
            end if;
         end;
         exit when not Parse_Ok;
      end loop;

      --  Fail closed if file exceeded Max_Lines without hitting EOF
      if Parse_Ok and then not Saw_EOF then
         Parse_Ok := False;
      end if;

      FFI_Close_Config_File;

      if Parse_Ok and then Is_Valid_Server_Config (New_Cfg) then
         Cfg      := New_Cfg;
         if Saw_Bind then
            Bind_Addr := New_Bind;
         end if;
         Has_Bind := Saw_Bind;
         Has_Port := Saw_Port;
         Ok       := True;
      else
         Ok := False;
      end if;
   end Load_Server_App_Config;

   procedure Install_Signal_Handlers is
   begin
      FFI_Install_Signals (Reset_Flags => True);
   end Install_Signal_Handlers;

   procedure Unmask_Coordinator_Signals is
   begin
      FFI_Install_Signals (Reset_Flags => False);
   end Unmask_Coordinator_Signals;

   procedure Check_Shutdown_Requested (Shutdown : out Boolean) is
   begin
      FFI_Check_Shutdown (Shutdown);
   end Check_Shutdown_Requested;

   procedure Check_Reload_Requested (Reload : out Boolean) is
   begin
      FFI_Take_Reload (Reload);
   end Check_Reload_Requested;

   procedure Random_Bytes_OS
     (Buf    : out Byte_Array;
      Status : out Status_Code)
   is
   begin
      FFI_Random_Bytes (Buf, Status);
   end Random_Bytes_OS;

   procedure Monotonic_Time_Ms (Now_Ms : out U64) is
   begin
      FFI_Monotonic_Ms (Now_Ms);
   end Monotonic_Time_Ms;

   procedure Load_External_Cert
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Find_Flag_Value (Flag_Cert, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Cert_Path (Val_Buf (1 .. Val_Len), Buf, Length, Loaded);
      end if;
   end Load_External_Cert;

   procedure Load_External_Key
     (Seed   : out Byte_Array;
      Loaded : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Seed   := [others => 0];
      Loaded := False;
      Find_Flag_Value (Flag_Key, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Key_Path (Val_Buf (1 .. Val_Len), Seed, Loaded);
      end if;
   end Load_External_Key;

   function CLI_Has_WWW return Boolean is
      N : constant Natural := FFI_Arg_Count;
   begin
      if N >= 2 then
         for I in 1 .. N - 1 loop
            if Arg_Equals (I, Flag_WWW) then
               pragma Assert (CLI_Arg_Matches_Spec (I, Flag_WWW));
               return FFI_Arg_Is_Nonempty (I + 1);
            end if;
         end loop;
      end if;
      return False;
   end CLI_Has_WWW;

   procedure Read_WWW_File_Chunk
     (Rel_Path    : Byte_Array;
      Path_Len    : Natural;
      File_Offset : U64;
      Buf         : out Byte_Array;
      Bytes_Read  : out Natural;
      Total_Size  : out U64;
      Found       : out Boolean)
   is
      Root_Buf   : CLI_Arg_Buffer;
      Root_Len   : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf        := [others => 0];
      Bytes_Read := 0;
      Total_Size := 0;
      Found      := False;
      if Path_Len = 0 then
         return;
      end if;
      Find_Flag_Value (Flag_WWW, Root_Buf, Root_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Root_Len > 0 then
         FFI_Read_WWW_Path
           (Root_Path   => Root_Buf (1 .. Root_Len),
            Rel_Path    => Rel_Path,
            Path_Len    => Path_Len,
            File_Offset => File_Offset,
            Buf         => Buf,
            Bytes_Read  => Bytes_Read,
            Total_Size  => Total_Size,
            Found       => Found);
      end if;
   end Read_WWW_File_Chunk;

   procedure Load_External_Any_Key
     (Seed     : out Byte_Array;
      RSA_DER  : out Byte_Array;
      RSA_Len  : out Natural;
      Key_Kind : out Natural;
      Loaded   : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Seed     := [others => 0];
      RSA_DER  := [others => 0];
      RSA_Len  := 0;
      Key_Kind := 0;
      Loaded   := False;
      Find_Flag_Value (Flag_Key, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Any_Key_Path
           (Val_Buf (1 .. Val_Len), Seed, RSA_DER, RSA_Len, Key_Kind, Loaded);
      end if;
   end Load_External_Any_Key;

   procedure Load_External_OCSP
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Find_Flag_Value (Flag_OCSP, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Raw_Path (Val_Buf (1 .. Val_Len), Buf, Length, Loaded);
      end if;
   end Load_External_OCSP;

   procedure Load_External_Client_CA
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Val_Buf    : CLI_Arg_Buffer;
      Val_Len    : CLI_Arg_Len_Type;
      Found_Flag : Boolean;
      Valid_Val  : Boolean;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Find_Flag_Value (Flag_MTLS_CA, Val_Buf, Val_Len, Found_Flag, Valid_Val);
      if Found_Flag and then Valid_Val and then Val_Len > 0 then
         FFI_Load_Cert_Path (Val_Buf (1 .. Val_Len), Buf, Length, Loaded);
      end if;
   end Load_External_Client_CA;

   procedure Load_SNI_Entry
     (Entry_Idx : Positive;
      Host_Buf  : out Byte_Array;
      Host_Len  : out Natural;
      Cert_Buf  : out Byte_Array;
      Cert_Len  : out Natural;
      Seed      : out Byte_Array;
      RSA_DER   : out Byte_Array;
      RSA_Len   : out Natural;
      Key_Kind  : out Natural;
      Loaded    : out Boolean)
   is
      N        : constant Natural := FFI_Arg_Count;
      Seen     : Natural := 0;
      Spec_Buf : CLI_Arg_Buffer;
      Spec_Len : CLI_Arg_Len_Type;
      Trunc    : Boolean;
   begin
      Host_Buf := [others => 0];
      Host_Len := 0;
      Cert_Buf := [others => 0];
      Cert_Len := 0;
      Seed     := [others => 0];
      RSA_DER  := [others => 0];
      RSA_Len  := 0;
      Key_Kind := 0;
      Loaded   := False;

      if N < 2 then
         return;
      end if;

      for I in 1 .. N - 1 loop
         pragma Loop_Invariant
           (Seen = Spec_SNI_Count (I - 1) and then Seen < Entry_Idx);
         if Arg_Equals (I, Flag_SNI) then
            Seen := Seen + 1;
            if Seen = Entry_Idx then
               Lemma_SNI_Count_Monotonic (I, N);
               FFI_Get_Arg (I + 1, Spec_Buf, Spec_Len, Trunc);
               if not Trunc and then Spec_Len >= 5 then
                  declare
                     C1 : Natural := 0;
                     C2 : Natural := 0;
                  begin
                     for K in 1 .. Spec_Len loop
                        pragma Loop_Invariant
                          (C1 <= Spec_Len and then C2 <= Spec_Len
                           and then (if C2 > 0 then C1 > 0 and then C2 > C1));
                        if Spec_Buf (K) = ':' then
                           if C1 = 0 then
                              C1 := K;
                           elsif C2 = 0 then
                              C2 := K;
                              exit;
                           end if;
                        end if;
                     end loop;

                     if C1 >= 2
                       and then C1 - 1 <= 128
                       and then C2 >= C1 + 2
                       and then C2 < Spec_Len
                     then
                        declare
                           HLen    : constant Positive := C1 - 1;
                           Cert_Ok : Boolean;
                           Key_Ok  : Boolean;
                           CL      : Natural;
                           RL      : Natural;
                           KK      : Natural;
                        begin
                           for H in 1 .. HLen loop
                              declare
                                 Ch : constant Character := Spec_Buf (H);
                              begin
                                 if Ch in 'A' .. 'Z' then
                                    Host_Buf (H) := Byte (Character'Pos (Ch) + 32);
                                 else
                                    Host_Buf (H) := Byte (Character'Pos (Ch));
                                 end if;
                              end;
                           end loop;

                           FFI_Load_Cert_Path
                             (Spec_Buf (C1 + 1 .. C2 - 1), Cert_Buf, CL, Cert_Ok);
                           FFI_Load_Any_Key_Path
                             (Spec_Buf (C2 + 1 .. Spec_Len),
                              Seed, RSA_DER, RL, KK, Key_Ok);

                           if Cert_Ok and then Key_Ok then
                              Host_Len := HLen;
                              Cert_Len := CL;
                              RSA_Len  := RL;
                              Key_Kind := KK;
                              Loaded   := True;
                           else
                              Host_Buf := [others => 0];
                              Cert_Buf := [others => 0];
                              Seed     := [others => 0];
                              RSA_DER  := [others => 0];
                           end if;
                        end;
                     end if;
                  end;
               end if;
               return;
            end if;
         end if;
      end loop;
   end Load_SNI_Entry;

end Sparquic.Transport;
