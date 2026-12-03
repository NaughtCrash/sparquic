pragma SPARK_Mode (On);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.App_Config; use Sparquic.App_Config;

--  Minimal, 1-to-1 OS & C syscall boundary wrapper.
--  All protocol, CLI, configuration, ECN, and timeout state machines live
--  above this layer in 100% SPARK_Mode (On) packages (Sparquic.Transport, etc.).
--
--  TRUSTED NATIVE BOUNDARY & ENVIRONMENTAL ASSUMPTIONS:
--  The body of Sparquic.OS_FFI has SPARK_Mode (Off) and wraps POSIX/WinSock2 C
--  primitives in src/c/quic_socket.c plus Ada.Command_Line / Ada.Text_IO.
--  Postconditions declared here are trusted boundary assumptions on the native
--  implementation, subject to the following explicit OS/hardware assumptions:
--    1. Monotonic clock (FFI_Monotonic_Ms): backed by CLOCK_MONOTONIC / mach /
--       QueryPerformanceCounter; monotonic progress is an OS assumption, not
--       enforced across independent calls via Network state.
--    2. Kernel CSPRNG (FFI_Random_Bytes): backed by getentropy / BCryptGenRandom /
--       /dev/urandom. Status = Ok indicates OS completion of Buf'Length bytes;
--       entropy quality and unpredictability are cryptographic OS assumptions,
--       and valid random output is NOT assumed to be non-zero or collision-free.
--    3. Network delivery & scheduling: FFI_Send_* Status = Ok indicates kernel
--       socket acceptance (not peer receipt); FFI_Park_Worker / FFI_Wait_Readable
--       wakeup latency depends on OS scheduler fairness.
--    4. Virtual memory (.bss & madvise): FFI_Map_Zero_BSS relies on OS kernel
--       zero-fill-on-demand (ZFOD) for static .bss allocations; FFI_Reclaim_Tail_Pages
--       relies on MADV_FREE/MADV_DONTNEED/MEM_RESET preserving valid zero-initialized
--       virtual mappings for subsequent writes.
package Sparquic.OS_FFI with
  Abstract_State =>
    (Network with Synchronous, External =>
       (Async_Readers, Async_Writers, Effective_Reads, Effective_Writes)),
  Initializes => Network
is
   Max_TX_Batch : constant := 64;
   subtype TX_Batch_Count is Natural range 0 .. Max_TX_Batch;
   subtype TX_Batch_Index is Positive range 1 .. Max_TX_Batch;

   type TX_Batch_Item is record
      Dest   : Endpoint      := Null_Endpoint;
      Pkt    : Datagram      := Empty_Datagram;
      Tx_ECN : ECN_Codepoint := ECN_Not_ECT;
   end record;

   Empty_TX_Batch_Item : constant TX_Batch_Item :=
     (Dest   => Null_Endpoint,
      Pkt    => Empty_Datagram,
      Tx_ECN => ECN_Not_ECT);

   type TX_Batch_Array is array (TX_Batch_Index) of TX_Batch_Item;

   Max_RX_Batch : constant := 32;
   subtype RX_Batch_Count is Natural range 0 .. Max_RX_Batch;
   subtype RX_Batch_Index is Positive range 1 .. Max_RX_Batch;

   type RX_Batch_Item is record
      From   : Endpoint      := Null_Endpoint;
      Pkt    : Datagram      := Empty_Datagram;
      Rx_ECN : ECN_Codepoint := ECN_Not_ECT;
   end record;

   Empty_RX_Batch_Item : constant RX_Batch_Item :=
     (From   => Null_Endpoint,
      Pkt    => Empty_Datagram,
      Rx_ECN => ECN_Not_ECT);

   type RX_Batch_Array is array (RX_Batch_Index) of RX_Batch_Item;

   subtype Addr16_Bytes is Byte_Array (1 .. 16);
   subtype Raw_ECN_Bits is Natural range 0 .. 3;

   Max_CLI_Arg_Len  : constant := 512;
   subtype CLI_Arg_Len_Type is Natural range 0 .. Max_CLI_Arg_Len;
   subtype CLI_Arg_Buffer   is String (1 .. Max_CLI_Arg_Len);

   Max_Cfg_Line_Len : constant := 512;
   subtype Cfg_Line_Len_Type is Natural range 0 .. Max_Cfg_Line_Len;
   subtype Cfg_Line_Buffer   is String (1 .. Max_Cfg_Line_Len);

   --  Pure ghost model of immutable OS process command-line arguments (argv).
   type Ghost_CLI_Arg is record
      Buf       : CLI_Arg_Buffer   := [others => ' '];
      Len       : CLI_Arg_Len_Type := 0;
      Truncated : Boolean          := False;
   end record
   with Ghost;

   procedure FFI_Bind
     (Is_V6      : Boolean;
      Addr16     : Addr16_Bytes;
      Port       : Port_Number;
      Reuse_Port : Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | IO_Error;

   function FFI_Has_Reuseport_LB return Boolean with
     Global => null;

   procedure FFI_Bind_Workers
     (Num_Workers : Positive;
      Is_V6       : Boolean;
      Addr16      : Addr16_Bytes;
      Port        : Port_Number;
      Status      : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Num_Workers <= 4,
     Post   => Status in Ok | IO_Error;

   procedure FFI_Activate_Worker (Worker_ID : Positive) with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   procedure FFI_Park_Worker
     (Worker_ID  : Positive;
      Timeout_Ms : Integer)
   with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   procedure FFI_Unpark_Worker (Worker_ID : Positive) with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   procedure FFI_CPU_Relax with
     Global => (In_Out => Network);

   procedure FFI_Send_ECN
     (Is_V6   : Boolean;
      Addr16  : Addr16_Bytes;
      Port    : Port_Number;
      Data    : Datagram_Buffer;
      Len     : Positive;
      Raw_ECN : Raw_ECN_Bits;
      Status  : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Len <= Max_Datagram_Size,
     Post   => Status in Ok | Closed | IO_Error;

   procedure FFI_Send_Batch_ECN
     (Items  : TX_Batch_Array;
      Count  : TX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => (for all I in 1 .. Count => Items (I).Pkt.Length > 0),
     Post   => (if Count = 0 then Status = Ok
                else Status in Ok | Closed | IO_Error);

   procedure FFI_Recv_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Closed
       and then (if Status = Ok then
                   (for all I in 1 .. Count => Items (I).Pkt.Length > 0)
                 else Count = 0);

   procedure FFI_Recv_ECN
     (Is_V6      : out Boolean;
      Addr16     : out Addr16_Bytes;
      Port       : out Port_Number;
      Data       : out Datagram_Buffer;
      Out_Len    : out Datagram_Length;
      Raw_ECN    : out Raw_ECN_Bits;
      Got_Packet : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Closed
       and then (if Got_Packet then
                   Status = Ok and then Out_Len > 0
                 else
                   Out_Len = 0
                   and then not Is_V6
                   and then Port = 0
                   and then Raw_ECN = 0
                   and then (for all I in Addr16'Range => Addr16 (I) = 0)
                   and then (for all I in Data'Range => Data (I) = 0));

   procedure FFI_Wait_Readable
     (Timeout_Ms : Natural;
      Readable   : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Timeout | Closed
       and then (Readable = (Status = Ok));

   procedure FFI_Close with
     Global => (In_Out => Network);

   --  OS CSPRNG byte fill. Status = Ok does NOT imply non-zero or unique bytes.
   procedure FFI_Random_Bytes
     (Buf    : out Byte_Array;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Buf'Length > 0 and then Buf'Length <= 256,
     Post   => Status in Ok | IO_Error
       and then (if Status /= Ok then
                   (for all I in Buf'Range => Buf (I) = 0));

   procedure FFI_Monotonic_Ms (Now_Ms : out U64) with
     Global => (In_Out => Network);

   procedure FFI_Install_Signals (Reset_Flags : Boolean) with
     Global => (In_Out => Network);

   procedure FFI_Check_Shutdown (Shutdown : out Boolean) with
     Global => (In_Out => Network);

   procedure FFI_Take_Reload (Reload : out Boolean) with
     Global => (In_Out => Network);

   procedure FFI_Set_Exit_Failure with
     Global => (In_Out => Network);

   procedure FFI_OS_Exit (Code : Natural) with
     Global => (In_Out => Network);

   procedure FFI_Log_Line (Msg : String) with
     Global => (In_Out => Network);

   function FFI_Arg_Count return Natural with
     Global => null;

   function Spec_CLI_Arg (Idx : Positive) return Ghost_CLI_Arg with
     Ghost,
     Global => null,
     Post   => (if Idx > FFI_Arg_Count then
                  Spec_CLI_Arg'Result.Len = 0
                  and then not Spec_CLI_Arg'Result.Truncated
                  and then (for all K in CLI_Arg_Buffer'Range =>
                              Spec_CLI_Arg'Result.Buf (K) = ' ')
                elsif Spec_CLI_Arg'Result.Truncated then
                  Spec_CLI_Arg'Result.Len = Max_CLI_Arg_Len
                else
                  (for all K in Spec_CLI_Arg'Result.Len + 1 .. Max_CLI_Arg_Len =>
                     Spec_CLI_Arg'Result.Buf (K) = ' '));

   function FFI_Arg_Is_Nonempty (Idx : Positive) return Boolean with
     Global => null,
     Post   => FFI_Arg_Is_Nonempty'Result =
       (Idx <= FFI_Arg_Count
        and then not Spec_CLI_Arg (Idx).Truncated
        and then Spec_CLI_Arg (Idx).Len in 1 .. Max_CLI_Arg_Len);

   procedure FFI_Get_Arg
     (Idx       : Positive;
      Buf       : out CLI_Arg_Buffer;
      Len       : out CLI_Arg_Len_Type;
      Truncated : out Boolean)
   with
     Global  => null,
     Depends => ((Buf, Len, Truncated) => Idx),
     Always_Terminates,
     Post    => Buf = Spec_CLI_Arg (Idx).Buf
       and then Len = Spec_CLI_Arg (Idx).Len
       and then Truncated = Spec_CLI_Arg (Idx).Truncated
       and then (if Idx > FFI_Arg_Count then Len = 0 and then not Truncated)
       and then (if Truncated then Len = Max_CLI_Arg_Len);

   procedure FFI_Open_Config_File
     (Path   : String;
      Opened : out Boolean)
   with
     Global => (In_Out => Network);

   procedure FFI_Read_Config_Line
     (Buf      : out Cfg_Line_Buffer;
      Len      : out Cfg_Line_Len_Type;
      EOF      : out Boolean;
      Overflow : out Boolean)
   with
     Global => (In_Out => Network),
     Post   => (if EOF then Len = 0 and then not Overflow
                elsif Overflow then Len <= Max_Cfg_Line_Len);

   procedure FFI_Close_Config_File with
     Global => (In_Out => Network);

   procedure FFI_Load_Cert_Path
     (Path   : String;
      Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then Length in 1 .. Buf'Length
                else Length = 0
                     and then (for all I in Buf'Range => Buf (I) = 0));

   procedure FFI_Load_Key_Path
     (Path   : String;
      Seed   : out Byte_Array;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Seed'First = 1 and then Seed'Length = 32,
     Post   => (if not Loaded then
                  (for all I in Seed'Range => Seed (I) = 0));

   procedure FFI_Load_Any_Key_Path
     (Path     : String;
      Seed     : out Byte_Array;
      RSA_DER  : out Byte_Array;
      RSA_Len  : out Natural;
      Key_Kind : out Natural;
      Loaded   : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Seed'First = 1 and then Seed'Length = 32
       and then RSA_DER'First = 1 and then RSA_DER'Length = 2600,
     Post   => (if Loaded then Key_Kind in 1 .. 3 and then RSA_Len <= 2600
                else Key_Kind = 0
                     and then RSA_Len = 0
                     and then (for all I in Seed'Range => Seed (I) = 0)
                     and then (for all I in RSA_DER'Range => RSA_DER (I) = 0));

   procedure FFI_Load_Raw_Path
     (Path   : String;
      Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= 4096,
     Post   => (if Loaded then Length in 1 .. Buf'Length
                else Length = 0
                     and then (for all I in Buf'Range => Buf (I) = 0));

   procedure FFI_Read_WWW_Path
     (Root_Path   : String;
      Rel_Path    : Byte_Array;
      Path_Len    : Positive;
      File_Offset : U64;
      Buf         : out Byte_Array;
      Bytes_Read  : out Natural;
      Total_Size  : out U64;
      Found       : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Rel_Path'First = 1
       and then Path_Len <= Rel_Path'Length
       and then Path_Len <= 256
       and then Buf'First = 1
       and then Buf'Length in 1 .. 65_536,
     Post   => (if Found then Bytes_Read <= Buf'Length
                else Bytes_Read = 0
                     and then Total_Size = 0
                     and then (for all I in Buf'Range => Buf (I) = 0));

   --  OS virtual-memory demand-zero (.bss) & madvise page-reclaim primitives.
   generic
      type Index_Type is range <>;
      type Element_Type is private;
      type Array_Type is array (Index_Type) of Element_Type;
   procedure FFI_Map_Zero_BSS (Arr : out Array_Type)
   with
     Global => null;

   generic
      type Index_Type is range <>;
      type Element_Type is private;
      type Array_Type is array (Index_Type) of Element_Type;
   procedure FFI_Reclaim_Tail_Pages
     (Arr   : in out Array_Type;
      First : Index_Type;
      Last  : Index_Type)
   with
     Global => (In_Out => Network);

end Sparquic.OS_FFI;
