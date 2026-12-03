pragma SPARK_Mode (Off);

with Ada.Command_Line;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with System;

package body Sparquic.OS_FFI is
   use Interfaces.C;

   Sock_FD  : aliased int := -1;
   Poll_FD  : aliased int := -1;
   Cfg_File : Ada.Text_IO.File_Type;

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

   procedure C_CPU_Relax
   with Import => True, Convention => C, External_Name => "quic_cpu_relax";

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
     (Path    : System.Address;
      Out_Buf : System.Address;
      Max_Len : int;
      Out_Len : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_cert_file";

   function C_Load_Key_File
     (Path       : System.Address;
      Out_Seed32 : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_key_file";

   function C_Read_WWW_File
     (WWW_Root  : System.Address;
      Rel_Path  : System.Address;
      Path_Len  : int;
      Offset    : Interfaces.Unsigned_64;
      Out_Buf   : System.Address;
      Max_Len   : int;
      Out_Read  : System.Address;
      Out_Total : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_read_www_file";

   function C_Load_Any_Key_File
     (Path        : System.Address;
      Out_Seed32  : System.Address;
      Out_RSA_DER : System.Address;
      Max_RSA_Len : int;
      Out_RSA_Len : System.Address;
      Out_Kind    : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_any_key_file";

   function C_Load_Raw_File
     (Path    : System.Address;
      Out_Buf : System.Address;
      Max_Len : int;
      Out_Len : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_load_raw_file";

   procedure C_Install_Signals (Reset_Flags : int)
   with Import => True, Convention => C, External_Name => "quic_install_signals";

   function C_Check_Shutdown return int
   with Import => True, Convention => C, External_Name => "quic_check_shutdown";

   function C_Take_Reload return int
   with Import => True, Convention => C, External_Name => "quic_take_reload";

   procedure C_OS_Exit (Code : int)
   with Import => True, Convention => C, External_Name => "quic_os_exit";

   procedure C_Reclaim_Zero_Pages
     (Ptr      : System.Address;
      Byte_Len : Interfaces.C.size_t)
   with Import => True, Convention => C, External_Name => "quic_reclaim_zero_pages";

   function Decode_ECN (V : int) return ECN_Codepoint is
   begin
      case V mod 4 is
         when 1      => return ECN_ECT1;
         when 2      => return ECN_ECT0;
         when 3      => return ECN_CE;
         when others => return ECN_Not_ECT;
      end case;
   end Decode_ECN;

   function Encode_ECN_Byte (E : ECN_Codepoint) return unsigned_char is
   begin
      case E is
         when ECN_Not_ECT => return 0;
         when ECN_ECT1    => return 1;
         when ECN_ECT0    => return 2;
         when ECN_CE      => return 3;
      end case;
   end Encode_ECN_Byte;

   procedure FFI_Bind
     (Is_V6      : Boolean;
      Addr16     : Addr16_Bytes;
      Port       : Port_Number;
      Reuse_Port : Boolean;
      Status     : out Status_Code)
   is
      Local_A : aliased Addr16_Bytes := Addr16;
      Rc      : int;
   begin
      FFI_Close;
      Rc := C_Net_Bind
        ((if Is_V6 then 1 else 0),
         Local_A (1)'Address,
         unsigned_short (Port),
         (if Reuse_Port then 1 else 0),
         Sock_FD'Address,
         Poll_FD'Address);
      Status := (if Rc = 0 then Ok else IO_Error);
   end FFI_Bind;

   function FFI_Has_Reuseport_LB return Boolean is
   begin
      return C_Has_Kernel_Reuseport_LB /= 0;
   end FFI_Has_Reuseport_LB;

   procedure FFI_Bind_Workers
     (Num_Workers : Positive;
      Is_V6       : Boolean;
      Addr16      : Addr16_Bytes;
      Port        : Port_Number;
      Status      : out Status_Code)
   is
      Local_A : aliased Addr16_Bytes := Addr16;
      Rc      : int;
   begin
      FFI_Close;
      Rc := C_Net_Bind_Workers
        (int (Num_Workers),
         (if Is_V6 then 1 else 0),
         Local_A (1)'Address,
         unsigned_short (Port),
         Sock_FD'Address,
         Poll_FD'Address);
      Status := (if Rc = 0 then Ok else IO_Error);
   end FFI_Bind_Workers;

   procedure FFI_Activate_Worker (Worker_ID : Positive) is
   begin
      C_Activate_Worker_Socket (int (Worker_ID));
   end FFI_Activate_Worker;

   procedure FFI_Park_Worker
     (Worker_ID  : Positive;
      Timeout_Ms : Integer)
   is
      Rc : int;
   begin
      Rc := C_Worker_Park (int (Worker_ID), int (Timeout_Ms));
      pragma Unreferenced (Rc);
   end FFI_Park_Worker;

   procedure FFI_Unpark_Worker (Worker_ID : Positive) is
   begin
      C_Worker_Unpark (int (Worker_ID));
   end FFI_Unpark_Worker;

   procedure FFI_CPU_Relax is
   begin
      C_CPU_Relax;
   end FFI_CPU_Relax;

   procedure FFI_Send_ECN
     (Is_V6   : Boolean;
      Addr16  : Addr16_Bytes;
      Port    : Port_Number;
      Data    : Datagram_Buffer;
      Len     : Positive;
      Raw_ECN : Raw_ECN_Bits;
      Status  : out Status_Code)
   is
      Local_A : aliased Addr16_Bytes := Addr16;
      Rc      : int;
   begin
      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;
      Rc := C_Net_Send_ECN
        (Sock_FD,
         (if Is_V6 then 1 else 0),
         Local_A (1)'Address,
         unsigned_short (Port),
         Data (1)'Address,
         int (Len),
         int (Raw_ECN));
      Status := (if Rc = 0 then Ok else IO_Error);
   end FFI_Send_ECN;

   procedure FFI_Send_Batch_ECN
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
         Descs (I).Tx_ECN := Encode_ECN_Byte (Items (I).Tx_ECN);
      end loop;
      Rc := C_Net_Send_Batch_ECN (Sock_FD, Descs (1)'Address, int (Count));
      Status := (if Rc = 0 then Ok else IO_Error);
   end FFI_Send_Batch_ECN;

   procedure FFI_Recv_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   is
      type Addr16_Matrix is array (RX_Batch_Index, 1 .. 16) of aliased Byte;
      Addrs   : Addr16_Matrix;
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
            N     : constant Natural := Natural'Min (Natural (Out_Cnt), Max_RX_Batch);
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
                  Items (I).Rx_ECN := Decode_ECN (Descs (I).Out_ECN);
               else
                  exit;
               end if;
            end loop;
            Count := Valid;
         end;
      end if;
      Status := Ok;
   end FFI_Recv_Batch_ECN;

   procedure FFI_Recv_ECN
     (Is_V6      : out Boolean;
      Addr16     : out Addr16_Bytes;
      Port       : out Port_Number;
      Data       : out Datagram_Buffer;
      Out_Len    : out Datagram_Length;
      Raw_ECN    : out Raw_ECN_Bits;
      Got_Packet : out Boolean;
      Status     : out Status_Code)
   is
      Out_V6   : aliased unsigned_char := 0;
      Peer_B   : aliased Addr16_Bytes  := [others => 0];
      Out_Port : aliased unsigned_short := 0;
      C_Len    : aliased int := 0;
      C_ECN    : aliased int := 0;
      Rc       : int;
   begin
      Is_V6      := False;
      Addr16     := [others => 0];
      Port       := 0;
      Data       := [others => 0];
      Out_Len    := 0;
      Raw_ECN    := 0;
      Got_Packet := False;

      if Sock_FD < 0 then
         Status := Closed;
         return;
      end if;

      Rc := C_Net_Recv_ECN
        (Sock_FD,
         Out_V6'Address,
         Peer_B (1)'Address,
         Out_Port'Address,
         Data (1)'Address,
         int (Max_Datagram_Size),
         C_Len'Address,
         C_ECN'Address);

      if Rc = 0 and then C_Len > 0 and then Natural (C_Len) <= Max_Datagram_Size then
         Is_V6      := (Out_V6 /= 0);
         Addr16     := Peer_B;
         Port       := Port_Number (Out_Port);
         Out_Len    := Natural (C_Len);
         Raw_ECN    := Natural (C_ECN mod 4);
         Got_Packet := True;
         Status     := Ok;
      else
         Status := Ok;
      end if;
   end FFI_Recv_ECN;

   procedure FFI_Wait_Readable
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
   end FFI_Wait_Readable;

   procedure FFI_Close is
   begin
      if Sock_FD >= 0 or else Poll_FD >= 0 then
         C_Net_Close (Sock_FD, Poll_FD);
      end if;
      Sock_FD := -1;
      Poll_FD := -1;
   end FFI_Close;

   procedure FFI_Random_Bytes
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
   end FFI_Random_Bytes;

   procedure FFI_Monotonic_Ms (Now_Ms : out U64) is
   begin
      Now_Ms := U64 (C_Monotonic_Ms);
   end FFI_Monotonic_Ms;

   procedure FFI_Install_Signals (Reset_Flags : Boolean) is
   begin
      C_Install_Signals ((if Reset_Flags then 1 else 0));
   end FFI_Install_Signals;

   procedure FFI_Check_Shutdown (Shutdown : out Boolean) is
   begin
      Shutdown := (C_Check_Shutdown /= 0);
   end FFI_Check_Shutdown;

   procedure FFI_Take_Reload (Reload : out Boolean) is
   begin
      Reload := (C_Take_Reload /= 0);
   end FFI_Take_Reload;

   procedure FFI_Set_Exit_Failure is
   begin
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end FFI_Set_Exit_Failure;

   procedure FFI_OS_Exit (Code : Natural) is
   begin
      C_OS_Exit (int (Code));
   end FFI_OS_Exit;

   procedure FFI_Log_Line (Msg : String) is
   begin
      Ada.Text_IO.Put_Line (Msg);
   end FFI_Log_Line;

   function FFI_Arg_Count return Natural is
   begin
      return Ada.Command_Line.Argument_Count;
   end FFI_Arg_Count;

   function Spec_CLI_Arg (Idx : Positive) return Ghost_CLI_Arg is
      Res : Ghost_CLI_Arg :=
        (Buf => [others => ' '], Len => 0, Truncated => False);
   begin
      if Idx <= Ada.Command_Line.Argument_Count then
         declare
            Arg : constant String := Ada.Command_Line.Argument (Idx);
         begin
            if Arg'Length <= Max_CLI_Arg_Len then
               for K in 1 .. Arg'Length loop
                  Res.Buf (K) := Arg (Arg'First + K - 1);
               end loop;
               Res.Len := Arg'Length;
            else
               for K in 1 .. Max_CLI_Arg_Len loop
                  Res.Buf (K) := Arg (Arg'First + K - 1);
               end loop;
               Res.Len       := Max_CLI_Arg_Len;
               Res.Truncated := True;
            end if;
         end;
      end if;
      return Res;
   end Spec_CLI_Arg;

   function FFI_Arg_Is_Nonempty (Idx : Positive) return Boolean is
   begin
      if Idx <= Ada.Command_Line.Argument_Count then
         declare
            Len : constant Natural := Ada.Command_Line.Argument (Idx)'Length;
         begin
            return Len in 1 .. Max_CLI_Arg_Len;
         end;
      end if;
      return False;
   end FFI_Arg_Is_Nonempty;

   procedure FFI_Get_Arg
     (Idx       : Positive;
      Buf       : out CLI_Arg_Buffer;
      Len       : out CLI_Arg_Len_Type;
      Truncated : out Boolean)
   is
   begin
      Buf       := [others => ' '];
      Len       := 0;
      Truncated := False;
      if Idx <= Ada.Command_Line.Argument_Count then
         declare
            Arg : constant String := Ada.Command_Line.Argument (Idx);
         begin
            if Arg'Length <= Max_CLI_Arg_Len then
               for K in 1 .. Arg'Length loop
                  Buf (K) := Arg (Arg'First + K - 1);
               end loop;
               Len := Arg'Length;
            else
               for K in 1 .. Max_CLI_Arg_Len loop
                  Buf (K) := Arg (Arg'First + K - 1);
               end loop;
               Len       := Max_CLI_Arg_Len;
               Truncated := True;
            end if;
         end;
      end if;
   end FFI_Get_Arg;

   procedure FFI_Open_Config_File
     (Path   : String;
      Opened : out Boolean)
   is
   begin
      if Ada.Text_IO.Is_Open (Cfg_File) then
         Ada.Text_IO.Close (Cfg_File);
      end if;
      Ada.Text_IO.Open (Cfg_File, Ada.Text_IO.In_File, Path);
      Opened := True;
   exception
      when others =>
         Opened := False;
   end FFI_Open_Config_File;

   procedure FFI_Read_Config_Line
     (Buf      : out Cfg_Line_Buffer;
      Len      : out Cfg_Line_Len_Type;
      EOF      : out Boolean;
      Overflow : out Boolean)
   is
      Last : Natural := 0;
   begin
      Buf      := [others => ' '];
      Len      := 0;
      EOF      := True;
      Overflow := False;
      if not Ada.Text_IO.Is_Open (Cfg_File) or else Ada.Text_IO.End_Of_File (Cfg_File) then
         return;
      end if;
      EOF := False;
      Ada.Text_IO.Get_Line (Cfg_File, Buf, Last);
      if Last = Max_Cfg_Line_Len and then not Ada.Text_IO.End_Of_File (Cfg_File) then
         --  Note: Get_Line stops at Buf'Last without consuming newline when line > 512 chars
         Overflow := True;
         Len      := Max_Cfg_Line_Len;
      else
         Len := Last;
      end if;
   exception
      when others =>
         Overflow := True;
   end FFI_Read_Config_Line;

   procedure FFI_Close_Config_File is
   begin
      if Ada.Text_IO.Is_Open (Cfg_File) then
         Ada.Text_IO.Close (Cfg_File);
      end if;
   exception
      when others =>
         null;
   end FFI_Close_Config_File;

   procedure FFI_Load_Cert_Path
     (Path   : String;
      Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Path_C : aliased char_array := To_C (Path);
      Out_L  : aliased int := 0;
      Rc     : int;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Rc := C_Load_Cert_File
        (Path_C (Path_C'First)'Address,
         Buf (Buf'First)'Address,
         int (Buf'Length),
         Out_L'Address);
      if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
         Length := Natural (Out_L);
         Loaded := True;
      else
         Buf := [others => 0];
      end if;
   end FFI_Load_Cert_Path;

   procedure FFI_Load_Key_Path
     (Path   : String;
      Seed   : out Byte_Array;
      Loaded : out Boolean)
   is
      Path_C : aliased char_array := To_C (Path);
      Rc     : int;
   begin
      Seed   := [others => 0];
      Rc     := C_Load_Key_File (Path_C (Path_C'First)'Address, Seed (Seed'First)'Address);
      Loaded := (Rc = 0);
      if not Loaded then
         Seed := [others => 0];
      end if;
   end FFI_Load_Key_Path;

   procedure FFI_Load_Any_Key_Path
     (Path     : String;
      Seed     : out Byte_Array;
      RSA_DER  : out Byte_Array;
      RSA_Len  : out Natural;
      Key_Kind : out Natural;
      Loaded   : out Boolean)
   is
      Path_C : aliased char_array := To_C (Path);
      Out_RL : aliased int := 0;
      Out_K  : aliased int := 0;
      Rc     : int;
   begin
      Seed     := [others => 0];
      RSA_DER  := [others => 0];
      RSA_Len  := 0;
      Key_Kind := 0;
      Loaded   := False;
      Rc := C_Load_Any_Key_File
        (Path_C (Path_C'First)'Address,
         Seed (Seed'First)'Address,
         RSA_DER (RSA_DER'First)'Address,
         int (RSA_DER'Length),
         Out_RL'Address,
         Out_K'Address);
      if Rc = 0
        and then Out_K in 1 .. 3
        and then Out_RL >= 0
        and then Natural (Out_RL) <= RSA_DER'Length
      then
         RSA_Len  := Natural (Out_RL);
         Key_Kind := Natural (Out_K);
         Loaded   := True;
      else
         Seed    := [others => 0];
         RSA_DER := [others => 0];
      end if;
   end FFI_Load_Any_Key_Path;

   procedure FFI_Load_Raw_Path
     (Path   : String;
      Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   is
      Path_C : aliased char_array := To_C (Path);
      Out_L  : aliased int := 0;
      Rc     : int;
   begin
      Buf    := [others => 0];
      Length := 0;
      Loaded := False;
      Rc := C_Load_Raw_File
        (Path_C (Path_C'First)'Address,
         Buf (Buf'First)'Address,
         int (Buf'Length),
         Out_L'Address);
      if Rc = 0 and then Out_L > 0 and then Natural (Out_L) <= Buf'Length then
         Length := Natural (Out_L);
         Loaded := True;
      else
         Buf := [others => 0];
      end if;
   end FFI_Load_Raw_Path;

   procedure FFI_Read_WWW_Path
     (Root_Path   : String;
      Rel_Path    : Byte_Array;
      Path_Len    : Positive;
      File_Offset : U64;
      Buf         : out Byte_Array;
      Bytes_Read  : out Natural;
      Total_Size  : out U64;
      Found       : out Boolean)
   is
      Root_C : aliased char_array := To_C (Root_Path);
      Out_R  : aliased int := 0;
      Out_T  : aliased Interfaces.Unsigned_64 := 0;
      Rc     : int;
   begin
      Buf        := [others => 0];
      Bytes_Read := 0;
      Total_Size := 0;
      Found      := False;
      Rc := C_Read_WWW_File
        (WWW_Root  => Root_C (Root_C'First)'Address,
         Rel_Path  => Rel_Path (Rel_Path'First)'Address,
         Path_Len  => int (Path_Len),
         Offset    => Interfaces.Unsigned_64 (File_Offset),
         Out_Buf   => Buf (Buf'First)'Address,
         Max_Len   => int (Buf'Length),
         Out_Read  => Out_R'Address,
         Out_Total => Out_T'Address);
      if Rc = 0 and then Out_R >= 0 and then Natural (Out_R) <= Buf'Length then
         Bytes_Read := Natural (Out_R);
         Total_Size := U64 (Out_T);
         Found      := True;
      else
         Buf := [others => 0];
      end if;
   end FFI_Read_WWW_Path;

   procedure FFI_Map_Zero_BSS (Arr : out Array_Type) is
      pragma SPARK_Mode (Off);
      pragma Warnings (Off, Arr);
   begin
      --  OS .bss pages are guaranteed zero-filled on demand (ZFOD) by the kernel.
      null;
   end FFI_Map_Zero_BSS;

   procedure FFI_Reclaim_Tail_Pages
     (Arr   : in out Array_Type;
      First : Index_Type;
      Last  : Index_Type)
   is
      pragma SPARK_Mode (Off);
   begin
      if Last >= First then
         declare
            Slot_Bytes  : constant Interfaces.C.size_t :=
              Interfaces.C.size_t (Array_Type'Component_Size / 8);
            Count       : constant Interfaces.C.size_t :=
              Interfaces.C.size_t (Index_Type'Pos (Last) - Index_Type'Pos (First) + 1);
            Reclaim_Len : constant Interfaces.C.size_t := Count * Slot_Bytes;
         begin
            C_Reclaim_Zero_Pages (Arr (First)'Address, Reclaim_Len);
         end;
      end if;
   end FFI_Reclaim_Tail_Pages;

end Sparquic.OS_FFI;
