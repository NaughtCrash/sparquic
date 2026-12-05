pragma SPARK_Mode (On);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.App_Config; use Sparquic.App_Config;
with Sparquic.OS_FFI;     use Sparquic.OS_FFI;

--  100% SPARK_Mode (On) UDP transport, ECN/endpoint marshaling, CLI argument
--  resolution, runtime configuration loader, credential/static-file loader,
--  and OS CSPRNG/clock facade over Sparquic.OS_FFI.
--
--  ENVIRONMENTAL ASSUMPTIONS:
--  Network operations never promise unconditional delivery: UDP datagrams may
--  be dropped, reordered, duplicated, or ECN-marked by intermediate routers,
--  and local socket calls may fail with IO_Error / Closed / Timeout depending
--  on OS socket state and interface availability.
package Sparquic.Transport is

   --  =========================================================================
   --  1. Logical Socket Lifecycle Model & Pure ECN / Endpoint Wire Conversions
   --  =========================================================================
   type Socket_Lifecycle_State is
     (Socket_Closed,
      Socket_Bound_Single,
      Socket_Bound_Worker_Pool);

   function Spec_Socket_After_Bind (Bind_Status : Status_Code) return Socket_Lifecycle_State is
     (if Bind_Status = Ok then Socket_Bound_Single else Socket_Closed)
   with
     Ghost,
     Global => null;

   function Spec_Socket_After_Bind_Workers
     (Bind_Status : Status_Code) return Socket_Lifecycle_State
   is
     (if Bind_Status = Ok then Socket_Bound_Worker_Pool else Socket_Closed)
   with
     Ghost,
     Global => null;

   function Spec_Socket_After_Close return Socket_Lifecycle_State is
     (Socket_Closed)
   with
     Ghost,
     Global => null;

   function Encode_ECN (E : ECN_Codepoint) return Raw_ECN_Bits is
     (case E is
         when ECN_Not_ECT => 0,
         when ECN_ECT1    => 1,
         when ECN_ECT0    => 2,
         when ECN_CE      => 3)
   with
     Global => null;

   function Decode_ECN (V : Raw_ECN_Bits) return ECN_Codepoint is
     (case V is
         when 0 => ECN_Not_ECT,
         when 1 => ECN_ECT1,
         when 2 => ECN_ECT0,
         when 3 => ECN_CE)
   with
     Global => null,
     Post   => Encode_ECN (Decode_ECN'Result) = V;

   pragma Assert (for all E in ECN_Codepoint => Decode_ECN (Encode_ECN (E)) = E);

   function Pack_IP_Bytes (Addr : IP_Address) return Addr16_Bytes with
     Global => null,
     Post   => (if Addr.Family = IPv4 then
                  (for all I in 1 .. 4 => Pack_IP_Bytes'Result (I) = Addr.V4 (I))
                  and then (for all I in 5 .. 16 => Pack_IP_Bytes'Result (I) = 0)
                else
                  (for all I in 1 .. 16 => Pack_IP_Bytes'Result (I) = Addr.V6 (I)));

   function Unpack_IP_Bytes
     (Is_V6  : Boolean;
      Addr16 : Addr16_Bytes) return IP_Address
   with
     Global => null,
     Post   => Unpack_IP_Bytes'Result.Family = (if Is_V6 then IPv6 else IPv4)
       and then (if Is_V6 then
                   (for all I in 1 .. 16 => Unpack_IP_Bytes'Result.V6 (I) = Addr16 (I))
                 else
                   (for all I in 1 .. 4 => Unpack_IP_Bytes'Result.V4 (I) = Addr16 (I)));

   Flag_Reuse_Port : constant String := "--reuseport";
   Flag_Workers    : constant String := "--workers";
   Flag_IPv6       : constant String := "--ipv6";
   Flag_Require_Hybrid_KEX : constant String := "--require-hybrid-kex";
   Flag_Retry      : constant String := "--retry";
   Flag_P256       : constant String := "--p256";
   Flag_Dev_Cert   : constant String := "--dev-cert";
   Flag_Cert       : constant String := "--cert";
   Flag_Key        : constant String := "--key";
   Flag_MTLS_CA    : constant String := "--mtls-ca";
   Flag_OCSP       : constant String := "--ocsp";
   Flag_SNI        : constant String := "--sni";
   Flag_Client_CA  : constant String := "--ca";
   Flag_Host       : constant String := "--host";
   Flag_Bind       : constant String := "--bind";
   Flag_Port       : constant String := "--port";
   Flag_Config     : constant String := "--config";
   Flag_WWW        : constant String := "--www";

   function CLI_Arg_Matches_Spec
     (Idx    : Positive;
      Target : String) return Boolean
   is
     (not Spec_CLI_Arg (Idx).Truncated
      and then Spec_CLI_Arg (Idx).Len = Target'Length
      and then (for all K in 1 .. Target'Length =>
                  Spec_CLI_Arg (Idx).Buf (K) = Target (K)))
   with
     Ghost,
     Global => null,
     Pre    => Target'First = 1 and then Target'Length <= Max_CLI_Arg_Len;

   function CLI_Flag_Present_Spec (Flag : String) return Boolean is
     (for some I in 1 .. FFI_Arg_Count => CLI_Arg_Matches_Spec (I, Flag))
   with
     Ghost,
     Global => null,
     Pre    => Flag'First = 1 and then Flag'Length <= Max_CLI_Arg_Len;

   function Spec_SNI_Count (Up_To : Natural) return Natural is
     (if Up_To = 0 then 0
      else Spec_SNI_Count (Up_To - 1)
           + (if CLI_Arg_Matches_Spec (Up_To, Flag_SNI) then 1 else 0))
   with
     Ghost,
     Global             => null,
     Subprogram_Variant => (Decreases => Up_To),
     Pre                => Up_To <= FFI_Arg_Count,
     Post               => Spec_SNI_Count'Result <= Up_To
       and then ((Spec_SNI_Count'Result > 0) =
                   (for some K in 1 .. Up_To => CLI_Arg_Matches_Spec (K, Flag_SNI)));

   --  Bind an IPv4 or IPv6 UDP socket to (Addr, Port) for the server.
   procedure Bind
     (Addr   : IP_Address;
      Port   : Port_Number;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | IO_Error;

   --  Returns True when OS kernel hashes SO_REUSEPORT UDP across worker sockets (Linux).
   function Has_Kernel_Reuseport_LB return Boolean with
     Global => null;

   --  Bind per-worker SO_REUSEPORT server sockets (Linux RX+TX+epoll, macOS per-worker TX + RX).
   procedure Bind_Server_Workers
     (Addr        : IP_Address;
      Port        : Port_Number;
      Num_Workers : Positive;
      Status      : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Num_Workers <= 4,
     Post   => Status in Ok | IO_Error;

   --  Bind the calling OS thread to Worker_ID's dedicated SO_REUSEPORT socket(s).
   procedure Activate_Worker_Socket
     (Worker_ID : Positive)
   with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   --  Park Worker_ID in kqueue(EVFILT_USER)/epoll until Unpark_Worker or Timeout_Ms (-1 = infinite).
   procedure Park_Worker
     (Worker_ID  : Positive;
      Timeout_Ms : Integer)
   with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   --  Wake parked Worker_ID via lock-free kqueue(NOTE_TRIGGER)/eventfd.
   procedure Unpark_Worker
     (Worker_ID : Positive)
   with
     Global => (In_Out => Network),
     Pre    => Worker_ID <= 4;

   --  Architecture-specific pause/yield hint for short bounded spin-wait loops.
   procedure CPU_Relax with
     Global => (In_Out => Network);

   --  Open an unbound IPv4 or IPv6 UDP socket for the client.
   procedure Open_Client
     (Family : Address_Family;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | IO_Error;

   --  Send a UDP datagram to Dest (IPv4 or IPv6).
   procedure Send_To
     (Dest   : Endpoint;
      Data   : Datagram;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Data.Length > 0,
     Post   => Status in Ok | Closed | IO_Error;

   --  Receive a UDP datagram with a millisecond timeout.
   procedure Receive_From
     (From       : out Endpoint;
      Data       : out Datagram;
      Timeout_Ms : Positive;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Timeout | Closed
       and then (if Status = Ok then Data.Length > 0
                 else Data.Length = 0 and then From = Null_Endpoint);

   --  Wait via kqueue(2)/epoll for socket readability up to Timeout_Ms (0 = immediate poll).
   procedure Wait_Readable
     (Timeout_Ms : Natural;
      Readable   : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Timeout | Closed
       and then (Readable = (Status = Ok));

   --  Non-blocking single-datagram receive for event-driven batch draining after Wait_Readable.
   procedure Receive_Nonblock
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Closed
       and then (if Got_Packet then Status = Ok and then Data.Length > 0
                 else Data.Length = 0 and then From = Null_Endpoint);

   --  Send UDP datagram with explicit IPv4/IPv6 ECN marking (ECT(0)/Not-ECT).
   procedure Send_To_ECN
     (Dest   : Endpoint;
      Data   : Datagram;
      Tx_ECN : ECN_Codepoint;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Data.Length > 0,
     Post   => Status in Ok | Closed | IO_Error;

   --  Send up to Max_TX_Batch UDP packets in a single batched C call.
   procedure Send_Batch_ECN
     (Items  : TX_Batch_Array;
      Count  : TX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => (for all I in 1 .. Count => Items (I).Pkt.Length > 0),
     Post   => (if Count = 0 then Status = Ok
                else Status in Ok | Closed | IO_Error);

   --  Drain up to Max_RX_Batch non-blocking UDP packets into Items in one C call.
   procedure Receive_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Closed
       and then (if Status = Ok then
                   (for all I in 1 .. Count => Items (I).Pkt.Length > 0)
                 else Count = 0);

   --  Receive a non-blocking UDP datagram along with kernel-reported RX ECN codepoint.
   procedure Receive_Nonblock_ECN
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Out_ECN    : out ECN_Codepoint;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => Status in Ok | Closed
       and then (if Got_Packet then Status = Ok and then Data.Length > 0
                 else Data.Length = 0
                      and then From = Null_Endpoint
                      and then Out_ECN = ECN_Not_ECT);

   --  Close the active UDP socket if open.
   procedure Close with
     Global => (In_Out => Network);

   --  Returns True if "--reuseport" was passed (enables kernel SO_REUSEPORT multi-worker fanout).
   function CLI_Reuse_Port return Boolean with
     Global => null,
     Post   => CLI_Reuse_Port'Result = CLI_Flag_Present_Spec (Flag_Reuse_Port);

   --  Returns "--workers <1..4>" count (default 1; >1 enables sharded multi-core worker pool).
   function CLI_Workers return Positive with
     Global => null,
     Post   => CLI_Workers'Result <= 4
       and then (if not CLI_Flag_Present_Spec (Flag_Workers) then
                   CLI_Workers'Result = 1);

   --  Returns True if "--ipv6" was passed among CLI arguments.
   function CLI_Use_IPv6 return Boolean with
     Global => null,
     Post   => CLI_Use_IPv6'Result = CLI_Flag_Present_Spec (Flag_IPv6);

   --  Returns True if "--retry" was passed (enables stateless RFC 9000 Retry on all Initials).
   function CLI_Require_Hybrid_KEX return Boolean with
     Global => null,
     Post => CLI_Require_Hybrid_KEX'Result = CLI_Flag_Present_Spec (Flag_Require_Hybrid_KEX);

   function CLI_Force_Retry return Boolean with
     Global => null,
     Post   => CLI_Force_Retry'Result = CLI_Flag_Present_Spec (Flag_Retry);

   --  Returns True if "--p256" was passed (selects built-in ECDSA P-256 WebPKI certificate).
   function CLI_Use_P256 return Boolean with
     Global => null,
     Post   => CLI_Use_P256'Result = CLI_Flag_Present_Spec (Flag_P256);

   --  Returns True if "--dev-cert" was explicitly passed to allow bundled demo certificates/keys.
   function CLI_Dev_Cert return Boolean with
     Global => null,
     Post   => CLI_Dev_Cert'Result = CLI_Flag_Present_Spec (Flag_Dev_Cert);

   --  Explicit CLI credential flag presence checks (fail closed when load fails).
   function CLI_Has_Cert return Boolean with
     Global => null,
     Post   => CLI_Has_Cert'Result = CLI_Flag_Present_Spec (Flag_Cert);

   function CLI_Has_Key return Boolean with
     Global => null,
     Post   => CLI_Has_Key'Result = CLI_Flag_Present_Spec (Flag_Key);

   function CLI_Has_Client_CA return Boolean with
     Global => null,
     Post   => CLI_Has_Client_CA'Result = CLI_Flag_Present_Spec (Flag_MTLS_CA);

   function CLI_Has_OCSP return Boolean with
     Global => null,
     Post   => CLI_Has_OCSP'Result = CLI_Flag_Present_Spec (Flag_OCSP);

   function CLI_SNI_Count return Natural with
     Global => null,
     Post   => CLI_SNI_Count'Result = Spec_SNI_Count (FFI_Arg_Count)
       and then CLI_SNI_Count'Result <= FFI_Arg_Count
       and then (CLI_Flag_Present_Spec (Flag_SNI) = (CLI_SNI_Count'Result > 0));

   function CLI_Has_Client_CA_Flag return Boolean with
     Global => null,
     Post   => CLI_Has_Client_CA_Flag'Result = CLI_Flag_Present_Spec (Flag_Client_CA);

   function CLI_Has_Bind return Boolean with
     Global => null,
     Post   => CLI_Has_Bind'Result = CLI_Flag_Present_Spec (Flag_Bind);

   function CLI_Has_Port return Boolean with
     Global => null,
     Post   => CLI_Has_Port'Result = CLI_Flag_Present_Spec (Flag_Port);

   --  Set process exit status to Failure (1) before exiting from an error path.
   procedure Set_Process_Failure with
     Global => (In_Out => Network);

   --  Flush standard streams and exit process immediately with Code (needed for Jorvik task pools).
   procedure OS_Exit (Code : Natural) with
     Global => (In_Out => Network);

   --  Log an operational server status line via OS stdout.
   procedure Log_Server_Line (Msg : String) with
     Global => (In_Out => Network);

   --  Load optional client trust anchor (--ca <path>, PEM/DER) and expected hostname (--host <name>).
   procedure Load_Client_CA_Or_Pinned
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then
                  CLI_Has_Client_CA_Flag and then Length in 1 .. Buf'Length
                else
                  Length = 0 and then (for all I in Buf'Range => Buf (I) = 0));

   procedure CLI_Expected_Host
     (Buf      : out Byte_Array;
      Length   : out Natural;
      Has_Host : out Boolean)
   with
     Global => null,
     Pre    => Buf'First = 1 and then Buf'Length = 255,
     Post   => (if Has_Host then
                  CLI_Flag_Present_Spec (Flag_Host) and then Length in 1 .. 255
                else
                  Length = 0 and then (for all I in Buf'Range => Buf (I) = 0));

   --  Resolve CLI "--bind <ip>" and "--port <port>" (with defaults 127.0.0.1 / ::1 and 4433).
   procedure CLI_Bind_Config
     (Addr : out IP_Address;
      Port : out Port_Number)
   with
     Global => null,
     Pre    => not Addr'Constrained,
     Post   => (if not CLI_Has_Bind then
                  Addr = (if CLI_Use_IPv6 then Loopback_V6_Addr else Loopback_V4_Addr))
       and then (if not CLI_Has_Port then Port = Default_Server_Port);

   --  Load optional external runtime config ("--config <file.properties>") without recompiling.
   --  Preserves Cfg and Bind_Addr unchanged if "--config" is absent or validation/parsing fails.
   procedure Load_Server_App_Config
     (Cfg       : in out Server_App_Config;
      Bind_Addr : in out IP_Address;
      Has_Bind  : out Boolean;
      Has_Port  : out Boolean;
      Loaded    : out Boolean;
      Ok        : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Server_Config (Cfg) and then not Bind_Addr'Constrained,
     Post   => Is_Valid_Server_Config (Cfg)
       and then Loaded = CLI_Flag_Present_Spec (Flag_Config)
       and then (if not Loaded then
                   Ok and then not Has_Bind and then not Has_Port
                   and then Cfg = Cfg'Old and then Bind_Addr = Bind_Addr'Old)
       and then (if not Ok then
                   Loaded and then not Has_Bind and then not Has_Port
                   and then Cfg = Cfg'Old and then Bind_Addr = Bind_Addr'Old)
       and then (if not Has_Bind then Bind_Addr = Bind_Addr'Old);

   --  Install SIGINT/SIGTERM/SIGHUP handlers for graceful server drain & shutdown.
   procedure Install_Signal_Handlers with
     Global => (In_Out => Network);

   --  Re-unmask SIGINT/SIGTERM/SIGHUP on coordinator thread without clearing pending flags.
   procedure Unmask_Coordinator_Signals with
     Global => (In_Out => Network);

   --  Returns True once SIGINT or SIGTERM has been received.
   procedure Check_Shutdown_Requested (Shutdown : out Boolean) with
     Global => (In_Out => Network);

   --  Returns True (and atomically clears flag) when SIGHUP certificate/config reload is requested.
   procedure Check_Reload_Requested (Reload : out Boolean) with
     Global => (In_Out => Network);

   --  Fill Buf with cryptographically secure random bytes via kernel CSPRNG.
   --  Propagates IO_Error and zeroes Buf on OS failure; Status = Ok does not claim
   --  non-zero or unique byte sequences.
   procedure Random_Bytes_OS
     (Buf    : out Byte_Array;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Buf'Length > 0 and then Buf'Length <= 256,
     Post   => Status in Ok | IO_Error
       and then (if Status /= Ok then
                   (for all I in Buf'Range => Buf (I) = 0));

   --  Read monotonic wall-clock time in milliseconds (for idle timeouts, PTO, RTT).
   procedure Monotonic_Time_Ms (Now_Ms : out U64) with
     Global => (In_Out => Network);

   --  Optionally load external DER certificate (--cert <path>) and 32B Ed25519 seed.
   procedure Load_External_Cert
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then
                  CLI_Has_Cert and then Length > 0 and then Length <= Buf'Length
                else
                  Length = 0 and then (for all I in Buf'Range => Buf (I) = 0));

   procedure Load_External_Key
     (Seed   : out Byte_Array;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Seed'First = 1 and then Seed'Length = 32,
     Post   => (if Loaded then CLI_Has_Key
                else (for all I in Seed'Range => Seed (I) = 0));

   --  Returns True if "--www <dir>" static file serving root was passed on CLI.
   function CLI_Has_WWW return Boolean with
     Global => null,
     Post   => (if CLI_Has_WWW'Result then CLI_Flag_Present_Spec (Flag_WWW));

   --  Read a chunk from a static file confined inside "--www <dir>" (O_NOFOLLOW + realpath).
   procedure Read_WWW_File_Chunk
     (Rel_Path    : Byte_Array;
      Path_Len    : Natural;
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
       and then Buf'Length >= 1
       and then Buf'Length <= 65_536,
     Post   => (if Found then
                  Path_Len > 0
                  and then CLI_Flag_Present_Spec (Flag_WWW)
                  and then Bytes_Read <= Buf'Length
                else
                  Bytes_Read = 0
                  and then Total_Size = 0
                  and then (for all I in Buf'Range => Buf (I) = 0));

   --  Load external Ed25519 (Kind=1), ECDSA P-256 (Kind=2), or RSA PKCS#8 DER (Kind=3) key (--key).
   procedure Load_External_Any_Key
     (Seed     : out Byte_Array;
      RSA_DER  : out Byte_Array;
      RSA_Len  : out Natural;
      Key_Kind : out Natural;
      Loaded   : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Seed'First = 1
       and then Seed'Length = 32
       and then RSA_DER'First = 1
       and then RSA_DER'Length = 2600,
     Post   => (if Loaded then
                  CLI_Has_Key and then Key_Kind in 1 .. 3 and then RSA_Len <= 2600
                else
                  Key_Kind = 0
                  and then RSA_Len = 0
                  and then (for all I in Seed'Range => Seed (I) = 0)
                  and then (for all I in RSA_DER'Range => RSA_DER (I) = 0));

   --  Load optional DER OCSP stapled response (--ocsp <path>, up to 1600 B).
   procedure Load_External_OCSP
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length = 1600,
     Post   => (if Loaded then
                  CLI_Has_OCSP and then Length in 1 .. 1600
                else
                  Length = 0 and then (for all I in Buf'Range => Buf (I) = 0));

   --  Load optional mTLS Client CA anchor (--mtls-ca <path>, PEM or DER up to App_Max_Cert_Size).
   procedure Load_External_Client_CA
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then
                  CLI_Has_Client_CA and then Length in 1 .. Buf'Length
                else
                  Length = 0 and then (for all I in Buf'Range => Buf (I) = 0));

   --  Load N-th (1..4) "--sni <hostname:cert_path:key_path>" virtual host entry from CLI.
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
   with
     Global => (In_Out => Network),
     Pre    => Entry_Idx <= 4
       and then Host_Buf'First = 1 and then Host_Buf'Length = 128
       and then Cert_Buf'First = 1 and then Cert_Buf'Length <= App_Max_Cert_Size
       and then Seed'First = 1 and then Seed'Length = 32
       and then RSA_DER'First = 1 and then RSA_DER'Length = 2600,
     Post   => (if Loaded then
                  Entry_Idx <= CLI_SNI_Count
                  and then Host_Len in 1 .. 128
                  and then Cert_Len in 1 .. Cert_Buf'Length
                  and then Key_Kind in 1 .. 3
                  and then RSA_Len <= 2600
                else
                  Host_Len = 0
                  and then Cert_Len = 0
                  and then RSA_Len = 0
                  and then Key_Kind = 0
                  and then (for all I in Host_Buf'Range => Host_Buf (I) = 0)
                  and then (for all I in Cert_Buf'Range => Cert_Buf (I) = 0)
                  and then (for all I in Seed'Range => Seed (I) = 0)
                  and then (for all I in RSA_DER'Range => RSA_DER (I) = 0));

end Sparquic.Transport;
