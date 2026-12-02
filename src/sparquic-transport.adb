pragma SPARK_Mode (Off);

with Ada.Command_Line;
with Ada.Text_IO;
with Interfaces.C;
with Interfaces.C.Strings;
with System;

package body Sparquic.Transport is
   use Interfaces.C;

   Sock_FD       : aliased int := -1;
   Poll_FD       : aliased int := -1;

   function C_Net_Bind
     (Is_V6      : int;
      Addr_Bytes : System.Address;
      Port       : unsigned_short;
      Reuse_Port : int;
      Out_Sock   : System.Address;
      Out_Poll   : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_net_bind";

   function C_Has_Kernel_Reuseport_LB return int
   with Import => True, Convention => C, External_Name => "quic_has_kernel_reuseport_lb";

   function C_Net_Bind_Workers
     (Num_Workers : int;
      Is_V6       : int;
      Addr_Bytes  : System.Address;
      Port        : unsigned_short;
      Out_Sock    : System.Address;
      Out_Poll    : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_net_bind_workers";

   procedure C_Activate_Worker_Socket (Worker_ID : int)
   with Import => True, Convention => C, External_Name => "quic_activate_worker_socket";

   function C_Worker_Park (Worker_ID : int; Timeout_Ms : int) return int
   with Import => True, Convention => C, External_Name => "quic_worker_park";

   procedure C_Worker_Unpark (Worker_ID : int)
   with Import => True, Convention => C, External_Name => "quic_worker_unpark";

   function C_Net_Wait_Readable
     (Poll_FD    : int;
      Sock_FD    : int;
      Timeout_Ms : int) return int
   with Import => True, Convention => C, External_Name => "quic_net_wait_readable";

   function C_Net_Recv_ECN
     (Sock_FD        : int;
      Out_Is_V6      : System.Address;
      Out_Peer_Bytes : System.Address;
      Out_Port       : System.Address;
      Out_Data       : System.Address;
      Max_Len        : int;
      Out_Len        : System.Address;
      Out_ECN        : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_net_recv_nonblock_ecn";

   function C_Net_Send_ECN
     (Sock_FD    : int;
      Is_V6      : int;
      Addr_Bytes : System.Address;
      Port       : unsigned_short;
      Data       : System.Address;
      Len        : int;
      Tx_ECN     : int) return int
   with Import => True, Convention => C, External_Name => "quic_net_send_to_ecn";

   type C_TX_Desc is record
      Data       : System.Address;
      Addr_Bytes : System.Address;
      Len        : int;
      Port       : unsigned_short;
      Is_V6      : unsigned_char;
      Tx_ECN     : unsigned_char;
   end record
   with Convention => C;

   type C_TX_Desc_Array is array (TX_Batch_Index) of C_TX_Desc
   with Convention => C;

   function C_Net_Send_Batch_ECN
     (Sock_FD : int;
      Items   : System.Address;
      Count   : int) return int
   with Import => True, Convention => C, External_Name => "quic_net_send_batch_ecn";

   type C_RX_Desc is record
      Data       : System.Address;
      Addr_Bytes : System.Address;
      Max_Len    : int;
      Out_Len    : int;
      Out_ECN    : int;
      Out_Port   : unsigned_short;
      Out_Is_V6  : unsigned_char;
   end record
   with Convention => C;

   type C_RX_Desc_Array is array (RX_Batch_Index) of C_RX_Desc
   with Convention => C;

   function C_Net_Recv_Batch_ECN
     (Sock_FD   : int;
      Items     : System.Address;
      Max_Count : int;
      Out_Count : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_net_recv_batch_ecn";

   procedure C_Net_Close (Sock : int; Poll : int)
   with Import => True, Convention => C, External_Name => "quic_net_close";

   function C_Random_Bytes (Buf : System.Address; Len : int) return int
   with Import => True, Convention => C, External_Name => "quic_random_bytes";

   function C_Monotonic_Ms return Interfaces.Unsigned_64
   with Import => True, Convention => C, External_Name => "quic_monotonic_ms";

   function C_Load_Cert_File
     (Path    : Interfaces.C.Strings.chars_ptr;
      Out_Buf : System.Address;
      Max_Len : int;
      Out_Len : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_cert_file";

   function C_Load_Key_File
     (Path       : Interfaces.C.Strings.chars_ptr;
      Out_Seed32 : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_key_file";

   function C_Read_WWW_File
     (WWW_Root  : Interfaces.C.Strings.chars_ptr;
      Rel_Path  : System.Address;
      Path_Len  : int;
      Offset    : Interfaces.Unsigned_64;
      Out_Buf   : System.Address;
      Max_Len   : int;
      Out_Read  : System.Address;
      Out_Total : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_read_www_file";

   function C_Load_Any_Key_File
     (Path        : Interfaces.C.Strings.chars_ptr;
      Out_Seed32  : System.Address;
      Out_RSA_DER : System.Address;
      Max_RSA_Len : int;
      Out_RSA_Len : System.Address;
      Out_Kind    : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_any_key_file";

   function C_Load_Raw_File
     (Path    : Interfaces.C.Strings.chars_ptr;
      Out_Buf : System.Address;
      Max_Len : int;
      Out_Len : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_raw_file";

   --  POSIX sigaction(SIGINT/SIGTERM/SIGHUP) bindings for graceful shutdown & atomic cert reload
   procedure C_Install_Signals (Reset_Flags : int)
   with Import => True, Convention => C, External_Name => "quic_install_signals";

   function C_Check_Shutdown return int
   with Import => True, Convention => C, External_Name => "quic_check_shutdown";

   function C_Take_Reload return int
   with Import => True, Convention => C, External_Name => "quic_take_reload";

   function Parse_ECN (V : int) return ECN_Codepoint is
   begin
      case V mod 4 is
         when 1      => return ECN_ECT1;
         when 2      => return ECN_ECT0;
         when 3      => return ECN_CE;
         when others => return ECN_Not_ECT;
      end case;
   end Parse_ECN;

   function Encode_ECN (E : ECN_Codepoint) return int is
   begin
      case E is
         when ECN_Not_ECT => return 0;
         when ECN_ECT1    => return 1;
         when ECN_ECT0    => return 2;
         when ECN_CE      => return 3;
      end case;
   end Encode_ECN;

   procedure Bind
     (Addr   : IP_Address;
      Port   : Port_Number;
      Status : out Status_Code)
   is
      V6_Flag   : constant int := (if Addr.Family = IPv6 then 1 else 0);
      RP_Flag   : constant int := (if CLI_Reuse_Port then 1 else 0);
      Addr_Buf  : array (1 .. 16) of Byte := [others => 0];
      Rc        : int;
   begin
      Close;
      if Addr.Family = IPv4 then
         for I in 1 .. 4 loop
            Addr_Buf (I) := Addr.V4 (I);
         end loop;
      else
         for I in 1 .. 16 loop
            Addr_Buf (I) := Addr.V6 (I);
         end loop;
      end if;

      Rc := C_Net_Bind
        (V6_Flag,
         Addr_Buf (1)'Address,
         unsigned_short (Port),
         RP_Flag,
         Sock_FD'Address,
         Poll_FD'Address);
      Status := (if Rc = 0 then Ok else IO_Error);
   end Bind;

   function Has_Kernel_Reuseport_LB return Boolean is
   begin
      return C_Has_Kernel_Reuseport_LB /= 0;
   end Has_Kernel_Reuseport_LB;

   procedure Bind_Server_Workers
     (Addr        : IP_Address;
      Port        : Port_Number;
      Num_Workers : Positive;
      Status      : out Status_Code)
   is
      V6_Flag  : constant int := (if Addr.Family = IPv6 then 1 else 0);
      Addr_Buf : array (1 .. 16) of Byte := [others => 0];
      Rc       : int;
   begin
      Close;
      if Addr.Family = IPv4 then
         for I in 1 .. 4 loop
            Addr_Buf (I) := Addr.V4 (I);
         end loop;
      else
         for I in 1 .. 16 loop
            Addr_Buf (I) := Addr.V6 (I);
         end loop;
      end if;

      Rc := C_Net_Bind_Workers
        (int (Num_Workers),
         V6_Flag,
         Addr_Buf (1)'Address,
         unsigned_short (Port),
         Sock_FD'Address,
         Poll_FD'Address);
      Status := (if Rc = 0 then Ok else IO_Error);
   end Bind_Server_Workers;

   procedure Activate_Worker_Socket
     (Worker_ID : Positive)
   is
   begin
      C_Activate_Worker_Socket (int (Worker_ID));
   end Activate_Worker_Socket;

   procedure Park_Worker
     (Worker_ID  : Positive;
      Timeout_Ms : Integer)
   is
      Rc : int;
   begin
      Rc := C_Worker_Park (int (Worker_ID), int (Timeout_Ms));
      pragma Unreferenced (Rc);
   end Park_Worker;

   procedure Unpark_Worker
     (Worker_ID : Positive)
   is
   begin
      C_Worker_Unpark (int (Worker_ID));
   end Unpark_Worker;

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
      Rc : int;
   begin
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;
      if Dest.Addr.Family = IPv4 then
         Rc := C_Net_Send_ECN
           (Sock_FD,
            0,
            Dest.Addr.V4 (1)'Address,
            unsigned_short (Dest.Port),
            Data.Data (1)'Address,
            int (Data.Length),
            Encode_ECN (Tx_ECN));
      else
         Rc := C_Net_Send_ECN
           (Sock_FD,
            1,
            Dest.Addr.V6 (1)'Address,
            unsigned_short (Dest.Port),
            Data.Data (1)'Address,
            int (Data.Length),
            Encode_ECN (Tx_ECN));
      end if;
      Status := (if Rc = 0 then Ok else IO_Error);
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
      Descs : C_TX_Desc_Array;
      Rc    : int;
   begin
      if Count = 0 then
         Status := Ok;
         return;
      end if;
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;
      for I in 1 .. Count loop
         Descs (I).Data := Items (I).Pkt.Data (1)'Address;
         if Items (I).Dest.Addr.Family = IPv4 then
            Descs (I).Is_V6      := 0;
            Descs (I).Addr_Bytes := Items (I).Dest.Addr.V4 (1)'Address;
         else
            Descs (I).Is_V6      := 1;
            Descs (I).Addr_Bytes := Items (I).Dest.Addr.V6 (1)'Address;
         end if;
         Descs (I).Len    := int (Items (I).Pkt.Length);
         Descs (I).Port   := unsigned_short (Items (I).Dest.Port);
         Descs (I).Tx_ECN := unsigned_char (Encode_ECN (Items (I).Tx_ECN));
      end loop;
      Rc := C_Net_Send_Batch_ECN (Sock_FD, Descs (1)'Address, int (Count));
      Status := (if Rc = 0 then Ok else IO_Error);
   end Send_Batch_ECN;

   procedure Receive_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   is
      type Addr16_Array is array (RX_Batch_Index, 1 .. 16) of aliased Byte;
      Addrs   : Addr16_Array;
      Descs   : C_RX_Desc_Array;
      Out_Cnt : aliased int := 0;
      Rc      : int;
   begin
      Count := 0;
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;
      for I in RX_Batch_Index loop
         Descs (I).Data       := Items (I).Pkt.Data (1)'Address;
         Descs (I).Addr_Bytes := Addrs (I, 1)'Address;
         Descs (I).Max_Len    := int (Max_Datagram_Size);
         Descs (I).Out_Len    := 0;
         Descs (I).Out_ECN    := 0;
         Descs (I).Out_Port   := 0;
         Descs (I).Out_Is_V6  := 0;
      end loop;
      Rc := C_Net_Recv_Batch_ECN
        (Sock_FD, Descs (1)'Address, int (Max_RX_Batch), Out_Cnt'Address);
      if Rc = 0 and then Out_Cnt > 0 then
         declare
            N : constant Natural := Natural'Min (Natural (Out_Cnt), Max_RX_Batch);
            Valid : Natural := 0;
         begin
            for I in 1 .. N loop
               if Descs (I).Out_Len > 0
                 and then Natural (Descs (I).Out_Len) <= Max_Datagram_Size
               then
                  Valid := Valid + 1;
                  Items (I).Pkt.Length := Natural (Descs (I).Out_Len);
                  if Descs (I).Out_Is_V6 = 0 then
                     Items (I).From :=
                       (Addr =>
                          (Family => IPv4,
                           V4     => [Addrs (I, 1), Addrs (I, 2), Addrs (I, 3), Addrs (I, 4)]),
                        Port => Port_Number (Descs (I).Out_Port));
                  else
                     declare
                        V6 : IPv6_Address;
                     begin
                        for K in 1 .. 16 loop
                           V6 (K) := Addrs (I, K);
                        end loop;
                        Items (I).From :=
                          (Addr => (Family => IPv6, V6 => V6),
                           Port => Port_Number (Descs (I).Out_Port));
                     end;
                  end if;
                  Items (I).Rx_ECN := Parse_ECN (Descs (I).Out_ECN);
               else
                  exit;
               end if;
            end loop;
            Count := Valid;
         end;
      end if;
      Status := Ok;
   end Receive_Batch_ECN;

   procedure Receive_Nonblock_ECN
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Out_ECN    : out ECN_Codepoint;
      Status     : out Status_Code)
   is
      Out_V6   : aliased unsigned_char := 0;
      Peer_B   : array (1 .. 16) of Byte;
      Out_Port : aliased unsigned_short := 0;
      Out_Len  : aliased int := 0;
      Raw_ECN  : aliased int := 0;
      Rc       : int;
   begin
      From       := Null_Endpoint;
      Data.Length := 0;
      Got_Packet := False;
      Out_ECN    := ECN_Not_ECT;

      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;

      Rc := C_Net_Recv_ECN
        (Sock_FD,
         Out_V6'Address,
         Peer_B (1)'Address,
         Out_Port'Address,
         Data.Data (1)'Address,
         int (Max_Datagram_Size),
         Out_Len'Address,
         Raw_ECN'Address);

      if Rc = 0 and then Out_Len > 0 and then Natural (Out_Len) <= Max_Datagram_Size then
         Data.Length := Natural (Out_Len);
         if Out_V6 = 0 then
            From :=
              (Addr =>
                 (Family => IPv4,
                  V4     => [Peer_B (1), Peer_B (2), Peer_B (3), Peer_B (4)]),
               Port => Port_Number (Out_Port));
         else
            declare
               V6 : IPv6_Address;
            begin
               for I in 1 .. 16 loop
                  V6 (I) := Peer_B (I);
               end loop;
               From := (Addr => (Family => IPv6, V6 => V6), Port => Port_Number (Out_Port));
            end;
         end if;
         Out_ECN    := Parse_ECN (Raw_ECN);
         Got_Packet := True;
         Status     := Ok;
      else
         Status := Ok;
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
      Rc : int;
   begin
      Readable := False;
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;
      Rc := C_Net_Wait_Readable (Poll_FD, Sock_FD, int (Timeout_Ms));
      if Rc > 0 then
         Readable := True;
         Status   := Ok;
      elsif Rc = 0 then
         Readable := False;
         Status   := Timeout;
      else
         Status := Closed;
      end if;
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
      From := Null_Endpoint;
      Data := Empty_Datagram;
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;

      --  Check immediately first in case datagram already arrived before Wait_Readable
      Receive_Nonblock (From, Data, Got, St);
      if Got then
         Status := Ok;
         return;
      end if;

      Wait_Readable (Timeout_Ms, Ready, St);
      if St = Closed then
         Status := Closed;
         return;
      end if;
      if not Ready then
         Status := Timeout;
         return;
      end if;

      Receive_Nonblock (From, Data, Got, St);
      if Got then
         Status := Ok;
      else
         Status := Timeout;
      end if;
   end Receive_From;

   procedure Close is
   begin
      if Sock_FD >= 0 or else Poll_FD >= 0 then
         C_Net_Close (Sock_FD, Poll_FD);
      end if;
      Sock_FD := -1;
      Poll_FD := -1;
   end Close;

   function CLI_Reuse_Port return Boolean is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--reuseport" then
            return True;
         end if;
      end loop;
      return False;
   end CLI_Reuse_Port;

   function CLI_Workers return Positive is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--workers" then
            declare
               Arg : constant String := Ada.Command_Line.Argument (I + 1);
               V   : Natural := 0;
            begin
               for Ch of Arg loop
                  if Ch in '0' .. '9' then
                     if V <= 100 then
                        V := V * 10 + (Character'Pos (Ch) - Character'Pos ('0'));
                     end if;
                  else
                     return 1;
                  end if;
               end loop;
               if V >= 1 and then V <= 4 then
                  return V;
               elsif V > 4 then
                  return 4;
               end if;
            end;
         end if;
      end loop;
      return 1;
   end CLI_Workers;

   function CLI_Use_IPv6 return Boolean is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--ipv6" then
            return True;
         end if;
      end loop;
      return False;
   end CLI_Use_IPv6;

   function CLI_Force_Retry return Boolean is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--retry" then
            return True;
         end if;
      end loop;
      return False;
   end CLI_Force_Retry;

   function Has_CLI_Flag (Flag : String) return Boolean is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = Flag then
            return True;
         end if;
      end loop;
      return False;
   end Has_CLI_Flag;

   function CLI_Use_P256 return Boolean is
   begin
      return Has_CLI_Flag ("--p256");
   end CLI_Use_P256;

   function CLI_Dev_Cert return Boolean is
   begin
      return Has_CLI_Flag ("--dev-cert");
   end CLI_Dev_Cert;

   function CLI_Has_Cert return Boolean is
   begin
      return Has_CLI_Flag ("--cert");
   end CLI_Has_Cert;

   function CLI_Has_Key return Boolean is
   begin
      return Has_CLI_Flag ("--key");
   end CLI_Has_Key;

   function CLI_Has_Client_CA return Boolean is
   begin
      return Has_CLI_Flag ("--mtls-ca");
   end CLI_Has_Client_CA;

   function CLI_Has_OCSP return Boolean is
   begin
      return Has_CLI_Flag ("--ocsp");
   end CLI_Has_OCSP;

   function CLI_SNI_Count return Natural is
      Count : Natural := 0;
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--sni" then
            if Count < Natural'Last then
               Count := Count + 1;
            end if;
         end if;
      end loop;
      return Count;
   end CLI_SNI_Count;

   function CLI_Has_Client_CA_Flag return Boolean is
   begin
      return Has_CLI_Flag ("--ca");
   end CLI_Has_Client_CA_Flag;

   function CLI_Has_Bind return Boolean is
   begin
      return Has_CLI_Flag ("--bind");
   end CLI_Has_Bind;

   function CLI_Has_Port return Boolean is
   begin
      return Has_CLI_Flag ("--port");
   end CLI_Has_Port;

   procedure Set_Process_Failure is
   begin
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end Set_Process_Failure;

   procedure Load_Client_CA_Or_Pinned
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--ca" then
            if I < Ada.Command_Line.Argument_Count then
               declare
                  Path_C : Interfaces.C.Strings.chars_ptr :=
                    Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
                  Out_L  : aliased int := 0;
                  Rc     : int;
               begin
                  Rc := C_Load_Cert_File
                    (Path_C, Buf (Buf'First)'Address, int (Buf'Length), Out_L'Address);
                  Interfaces.C.Strings.Free (Path_C);
                  if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
                     Length := Natural (Out_L);
                     Loaded := True;
                  end if;
               end;
            end if;
            return;
         end if;
      end loop;
   end Load_Client_CA_Or_Pinned;

   procedure CLI_Expected_Host
     (Buf      : out Byte_Array;
      Length   : out Natural;
      Has_Host : out Boolean)
   is
   begin
      Buf      := [others => 0];
      Length   := 0;
      Has_Host := False;
      for I in 1 .. Ada.Command_Line.Argument_Count loop
         if Ada.Command_Line.Argument (I) = "--host" then
            if I < Ada.Command_Line.Argument_Count then
               declare
                  Arg : constant String := Ada.Command_Line.Argument (I + 1);
               begin
                  if Arg'Length in 1 .. 255 then
                     for K in 1 .. Arg'Length loop
                        Buf (K) := Byte (Character'Pos (Arg (Arg'First + K - 1)));
                     end loop;
                     Length   := Arg'Length;
                     Has_Host := True;
                  end if;
               end;
            end if;
            return;
         end if;
      end loop;
   end CLI_Expected_Host;

   function Parse_IPv4 (S : String; Ok : out Boolean) return IP_Address is
      Parts : IPv4_Address := [0, 0, 0, 0];
      Idx   : Natural := 1;
      Val   : Natural := 0;
      Digit : Boolean := False;
   begin
      Ok := False;
      for Ch of S loop
         if Ch in '0' .. '9' then
            Val   := Val * 10 + (Character'Pos (Ch) - Character'Pos ('0'));
            Digit := True;
            if Val > 255 then
               return Any_V4_Addr;
            end if;
         elsif Ch = '.' and then Digit and then Idx < 4 then
            Parts (Idx) := Byte (Val);
            Idx   := Idx + 1;
            Val   := 0;
            Digit := False;
         else
            return Any_V4_Addr;
         end if;
      end loop;
      if Idx /= 4 or else not Digit then
         return Any_V4_Addr;
      end if;
      Parts (4) := Byte (Val);
      Ok := True;
      return (Family => IPv4, V4 => Parts);
   end Parse_IPv4;

   procedure CLI_Bind_Config
     (Addr : out IP_Address;
      Port : out Port_Number)
   is
      N     : constant Natural := Ada.Command_Line.Argument_Count;
      Valid : Boolean;
   begin
      Addr := (if CLI_Use_IPv6 then Loopback_V6_Addr else Loopback_V4_Addr);
      Port := Default_Server_Port;
      for I in 1 .. N loop
         if Ada.Command_Line.Argument (I) = "--bind" and then I < N then
            declare
               S : constant String := Ada.Command_Line.Argument (I + 1);
            begin
               if S = "::" then
                  Addr := Any_V6_Addr;
               elsif S = "::1" then
                  Addr := Loopback_V6_Addr;
               else
                  declare
                     P4 : constant IP_Address := Parse_IPv4 (S, Valid);
                  begin
                     if Valid then
                        Addr := P4;
                     end if;
                  end;
               end if;
            end;
         elsif Ada.Command_Line.Argument (I) = "--port" and then I < N then
            begin
               Port := Port_Number'Value (Ada.Command_Line.Argument (I + 1));
            exception
               when Constraint_Error =>
                  Port := Default_Server_Port;
            end;
         end if;
      end loop;
   end CLI_Bind_Config;

   function Trim_ASCII (S : String) return String is
      L : Positive := S'First;
      R : Natural  := S'Last;
   begin
      if S'Length = 0 then
         return "";
      end if;
      while L <= S'Last and then (S (L) = ' ' or else S (L) = ASCII.HT or else S (L) = ASCII.CR) loop
         exit when L = S'Last;
         L := L + 1;
      end loop;
      if S (L) = ' ' or else S (L) = ASCII.HT or else S (L) = ASCII.CR then
         return "";
      end if;
      while R >= L and then (S (R) = ' ' or else S (R) = ASCII.HT or else S (R) = ASCII.CR) loop
         R := R - 1;
      end loop;
      if R < L then
         return "";
      end if;
      return S (L .. R);
   end Trim_ASCII;

   procedure Load_Server_App_Config
     (Cfg       : in out Server_App_Config;
      Bind_Addr : in out IP_Address;
      Has_Bind  : out Boolean;
      Has_Port  : out Boolean;
      Loaded    : out Boolean;
      Ok        : out Boolean)
   is
      N          : constant Natural := Ada.Command_Line.Argument_Count;
      Path_Found : Boolean := False;
      File       : Ada.Text_IO.File_Type;
      New_Cfg    : Server_App_Config := Default_Server_App_Config;
      New_Bind   : IP_Address := Bind_Addr;
      Saw_Bind   : Boolean := False;
      Saw_Port   : Boolean := False;
      Parse_Ok   : Boolean := True;
   begin
      Has_Bind := False;
      Has_Port := False;
      Loaded   := False;
      Ok       := True;

      for I in 1 .. N loop
         if Ada.Command_Line.Argument (I) = "--config" then
            Path_Found := True;
            if I = N then
               Loaded := True;
               Ok     := False;
               return;
            end if;
            declare
               Path : constant String := Ada.Command_Line.Argument (I + 1);
            begin
               Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
            exception
               when others =>
                  Loaded := True;
                  Ok     := False;
                  return;
            end;

            Loaded := True;
            while not Ada.Text_IO.End_Of_File (File) and then Parse_Ok loop
               declare
                  Raw_Line : constant String := Ada.Text_IO.Get_Line (File);
                  Line     : constant String := Trim_ASCII (Raw_Line);
                  Eq_Pos   : Natural := 0;
               begin
                  if Line'Length > 0
                    and then Line (Line'First) /= '#'
                    and then Line (Line'First) /= '!'
                  then
                     for K in Line'Range loop
                        if Line (K) = '=' then
                           Eq_Pos := K;
                           exit;
                        end if;
                     end loop;

                     if Eq_Pos <= Line'First or else Eq_Pos >= Line'Last then
                        Parse_Ok := False;
                     else
                        declare
                           Key : constant String :=
                             Trim_ASCII (Line (Line'First .. Eq_Pos - 1));
                           Val : constant String :=
                             Trim_ASCII (Line (Eq_Pos + 1 .. Line'Last));
                        begin
                           if Key = "bind_ip" then
                              if Val = "::" then
                                 New_Bind := Any_V6_Addr;
                                 Saw_Bind := True;
                              elsif Val = "::1" then
                                 New_Bind := Loopback_V6_Addr;
                                 Saw_Bind := True;
                              else
                                 declare
                                    V4_Ok : Boolean;
                                    P4    : constant IP_Address := Parse_IPv4 (Val, V4_Ok);
                                 begin
                                    if V4_Ok then
                                       New_Bind := P4;
                                       Saw_Bind := True;
                                    else
                                       Parse_Ok := False;
                                    end if;
                                 end;
                              end if;
                           elsif Key = "bind_port" then
                              New_Cfg.Bind_Port := Port_Number'Value (Val);
                              Saw_Port := True;
                           elsif Key = "max_connections" then
                              New_Cfg.Soft_Max_Connections := Positive'Value (Val);
                           elsif Key = "idle_timeout_ms" then
                              New_Cfg.Idle_Timeout_Ms := U64'Value (Val);
                           elsif Key = "drain_period_ms" then
                              New_Cfg.Drain_Period_Ms := U64'Value (Val);
                           elsif Key = "socket_poll_timeout_ms" then
                              New_Cfg.Socket_Poll_Timeout_Ms := Natural'Value (Val);
                           elsif Key = "max_handshake_retries" then
                              New_Cfg.Max_Handshake_Retries := Natural'Value (Val);
                           elsif Key = "retry_hs_threshold" then
                              New_Cfg.Retry_HS_Threshold := Natural'Value (Val);
                           elsif Key = "initial_max_data" then
                              New_Cfg.Initial_Max_Data := U64'Value (Val);
                           elsif Key = "initial_max_stream_data" then
                              New_Cfg.Initial_Max_Stream_Data := U64'Value (Val);
                           elsif Key = "initial_max_streams_bidi" then
                              New_Cfg.Initial_Max_Streams_Bidi := U64'Value (Val);
                           elsif Key = "initial_max_streams_uni" then
                              New_Cfg.Initial_Max_Streams_Uni := U64'Value (Val);
                           elsif Key = "max_udp_payload_size" then
                              New_Cfg.Max_UDP_Payload_Size := U64'Value (Val);
                           elsif Key = "ack_delay_exponent" then
                              New_Cfg.Ack_Delay_Exponent := U64'Value (Val);
                           elsif Key = "max_ack_delay_ms" then
                              New_Cfg.Max_Ack_Delay_Ms := U64'Value (Val);
                           elsif Key = "active_cid_limit" then
                              New_Cfg.Active_CID_Limit := U64'Value (Val);
                           else
                              Parse_Ok := False;
                           end if;
                        exception
                           when Constraint_Error =>
                              Parse_Ok := False;
                        end;
                     end if;
                  end if;
               end;
            end loop;

            if Ada.Text_IO.Is_Open (File) then
               Ada.Text_IO.Close (File);
            end if;

            if Parse_Ok and then Is_Valid_Server_Config (New_Cfg) then
               Cfg       := New_Cfg;
               Bind_Addr := New_Bind;
               Has_Bind  := Saw_Bind;
               Has_Port  := Saw_Port;
               Ok        := True;
            else
               Ok := False;
            end if;
            return;
         end if;
      end loop;

      if not Path_Found then
         Loaded := False;
         Ok     := True;
      end if;
   end Load_Server_App_Config;

   procedure Install_Signal_Handlers is
   begin
      C_Install_Signals (1);
   end Install_Signal_Handlers;

   procedure Check_Shutdown_Requested (Shutdown : out Boolean) is
   begin
      Shutdown := (C_Check_Shutdown /= 0);
   end Check_Shutdown_Requested;

   procedure Check_Reload_Requested (Reload : out Boolean) is
   begin
      Reload := (C_Take_Reload /= 0);
   end Check_Reload_Requested;

   procedure Random_Bytes_OS
     (Buf    : out Byte_Array;
      Status : out Status_Code)
   is
      Rc : int;
   begin
      Buf := [others => 0];
      if Buf'Length > 0 then
         Rc := C_Random_Bytes (Buf (Buf'First)'Address, int (Buf'Length));
         if Rc /= 0 then
            Buf    := [others => 0];
            Status := IO_Error;
            return;
         end if;
      end if;
      Status := Ok;
   end Random_Bytes_OS;

   procedure Monotonic_Time_Ms (Now_Ms : out U64) is
   begin
      Now_Ms := U64 (C_Monotonic_Ms);
   end Monotonic_Time_Ms;

   procedure Load_External_Cert
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--cert" then
            declare
               Path_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Out_L  : aliased int := 0;
               Rc     : int;
            begin
               Rc := C_Load_Cert_File
                 (Path_C, Buf (Buf'First)'Address, int (Buf'Length), Out_L'Address);
               Interfaces.C.Strings.Free (Path_C);
               if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
                  Length := Natural (Out_L);
                  Loaded := True;
               end if;
            end;
            return;
         end if;
      end loop;
   end Load_External_Cert;

   procedure Load_External_Key
     (Seed   : out Byte_Array;
      Loaded : out Boolean)
   is
   begin
      Seed   := [others => 0];
      Loaded := False;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--key" then
            declare
               Path_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Rc     : int;
            begin
               Rc := C_Load_Key_File (Path_C, Seed (Seed'First)'Address);
               Interfaces.C.Strings.Free (Path_C);
               Loaded := (Rc = 0);
            end;
            return;
         end if;
      end loop;
   end Load_External_Key;

   function CLI_Has_WWW return Boolean is
   begin
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--www"
           and then Ada.Command_Line.Argument (I + 1)'Length > 0
         then
            return True;
         end if;
      end loop;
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
      Dummy_Rel : aliased constant Byte := 0;
   begin
      Buf        := [others => 0];
      Bytes_Read := 0;
      Total_Size := 0;
      Found      := False;
      if Path_Len = 0 then
         return;
      end if;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--www" then
            declare
               Root_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Out_R  : aliased int := 0;
               Out_T  : aliased Interfaces.Unsigned_64 := 0;
               Rel_A  : constant System.Address :=
                 (if Rel_Path'Length > 0 then Rel_Path (Rel_Path'First)'Address
                  else Dummy_Rel'Address);
               Rc     : int;
            begin
               Rc := C_Read_WWW_File
                 (WWW_Root  => Root_C,
                  Rel_Path  => Rel_A,
                  Path_Len  => int (Path_Len),
                  Offset    => Interfaces.Unsigned_64 (File_Offset),
                  Out_Buf   => Buf (Buf'First)'Address,
                  Max_Len   => int (Buf'Length),
                  Out_Read  => Out_R'Address,
                  Out_Total => Out_T'Address);
               Interfaces.C.Strings.Free (Root_C);
               if Rc = 0 and then Out_R >= 0 and then Natural (Out_R) <= Buf'Length then
                  Bytes_Read := Natural (Out_R);
                  Total_Size := U64 (Out_T);
                  Found      := True;
               end if;
            end;
            return;
         end if;
      end loop;
   end Read_WWW_File_Chunk;

   procedure Load_External_Any_Key
     (Seed     : out Byte_Array;
      RSA_DER  : out Byte_Array;
      RSA_Len  : out Natural;
      Key_Kind : out Natural;
      Loaded   : out Boolean)
   is
   begin
      Seed     := [others => 0];
      RSA_DER  := [others => 0];
      RSA_Len  := 0;
      Key_Kind := 0;
      Loaded   := False;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--key" then
            declare
               Path_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Out_RL : aliased int := 0;
               Out_K  : aliased int := 0;
               Rc     : int;
            begin
               Rc := C_Load_Any_Key_File
                 (Path_C,
                  Seed (Seed'First)'Address,
                  RSA_DER (RSA_DER'First)'Address,
                  int (RSA_DER'Length),
                  Out_RL'Address,
                  Out_K'Address);
               Interfaces.C.Strings.Free (Path_C);
               if Rc = 0
                 and then Out_K in 1 .. 3
                 and then Out_RL >= 0
                 and then Natural (Out_RL) <= RSA_DER'Length
               then
                  RSA_Len  := Natural (Out_RL);
                  Key_Kind := Natural (Out_K);
                  Loaded   := True;
               end if;
            end;
            return;
         end if;
      end loop;
   end Load_External_Any_Key;

   procedure Load_External_OCSP
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--ocsp" then
            declare
               Path_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Out_L  : aliased int := 0;
               Rc     : int;
            begin
               Rc := C_Load_Raw_File
                 (Path_C, Buf (Buf'First)'Address, int (Buf'Length), Out_L'Address);
               Interfaces.C.Strings.Free (Path_C);
               if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
                  Length := Natural (Out_L);
                  Loaded := True;
               end if;
            end;
            return;
         end if;
      end loop;
   end Load_External_OCSP;

   procedure Load_External_Client_CA
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--mtls-ca" then
            declare
               Path_C : Interfaces.C.Strings.chars_ptr :=
                 Interfaces.C.Strings.New_String (Ada.Command_Line.Argument (I + 1));
               Out_L  : aliased int := 0;
               Rc     : int;
            begin
               Rc := C_Load_Cert_File
                 (Path_C, Buf (Buf'First)'Address, int (Buf'Length), Out_L'Address);
               Interfaces.C.Strings.Free (Path_C);
               if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
                  Length := Natural (Out_L);
                  Loaded := True;
               end if;
            end;
            return;
         end if;
      end loop;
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
      Seen : Natural := 0;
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

      for I in 1 .. Ada.Command_Line.Argument_Count - 1 loop
         if Ada.Command_Line.Argument (I) = "--sni" then
            Seen := Seen + 1;
            if Seen = Entry_Idx then
               declare
                  Spec : constant String := Ada.Command_Line.Argument (I + 1);
                  C1   : Natural := 0;
                  C2   : Natural := 0;
               begin
                  for K in Spec'Range loop
                     if Spec (K) = ':' then
                        if C1 = 0 then
                           C1 := K;
                        elsif C2 = 0 then
                           C2 := K;
                           exit;
                        end if;
                     end if;
                  end loop;

                  if C1 > Spec'First
                    and then C2 > C1 + 1
                    and then C2 < Spec'Last
                    and then C1 - Spec'First <= 128
                  then
                     declare
                        HLen   : constant Positive := C1 - Spec'First;
                        Cert_P : Interfaces.C.Strings.chars_ptr :=
                          Interfaces.C.Strings.New_String (Spec (C1 + 1 .. C2 - 1));
                        Key_P  : Interfaces.C.Strings.chars_ptr :=
                          Interfaces.C.Strings.New_String (Spec (C2 + 1 .. Spec'Last));
                        Out_CL : aliased int := 0;
                        Out_RL : aliased int := 0;
                        Out_KK : aliased int := 0;
                        Rc_C   : int;
                        Rc_K   : int;
                     begin
                        for H in 1 .. HLen loop
                           declare
                              Ch : constant Character := Spec (Spec'First + H - 1);
                           begin
                              if Ch in 'A' .. 'Z' then
                                 Host_Buf (H) := Byte (Character'Pos (Ch) + 32);
                              else
                                 Host_Buf (H) := Byte (Character'Pos (Ch));
                              end if;
                           end;
                        end loop;
                        Rc_C := C_Load_Cert_File
                          (Cert_P, Cert_Buf (Cert_Buf'First)'Address,
                           int (Cert_Buf'Length), Out_CL'Address);
                        Rc_K := C_Load_Any_Key_File
                          (Key_P, Seed (Seed'First)'Address,
                           RSA_DER (RSA_DER'First)'Address, int (RSA_DER'Length),
                           Out_RL'Address, Out_KK'Address);
                        Interfaces.C.Strings.Free (Cert_P);
                        Interfaces.C.Strings.Free (Key_P);

                        if Rc_C = 0
                          and then Rc_K = 0
                          and then Out_CL > 0
                          and then Natural (Out_CL) <= Cert_Buf'Length
                          and then Out_KK in 1 .. 3
                          and then Out_RL >= 0
                          and then Natural (Out_RL) <= RSA_DER'Length
                        then
                           Host_Len := HLen;
                           Cert_Len := Natural (Out_CL);
                           RSA_Len  := Natural (Out_RL);
                           Key_Kind := Natural (Out_KK);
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
               return;
            end if;
         end if;
      end loop;
   end Load_SNI_Entry;

end Sparquic.Transport;
