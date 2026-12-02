pragma SPARK_Mode (On);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.App_Config; use Sparquic.App_Config;

package Sparquic.Transport with
  Abstract_State =>
    (Network with External =>
       (Async_Readers, Async_Writers, Effective_Reads, Effective_Writes)),
  Initializes => Network
is
   --  Bind an IPv4 or IPv6 UDP socket to (Addr, Port) for the server.
   procedure Bind
     (Addr   : IP_Address;
      Port   : Port_Number;
      Status : out Status_Code)
   with
     Global => (In_Out => Network);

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
     Pre    => Num_Workers <= 4;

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

   --  Open an unbound IPv4 or IPv6 UDP socket for the client.
   procedure Open_Client
     (Family : Address_Family;
      Status : out Status_Code)
   with
     Global => (In_Out => Network);

   --  Send a UDP datagram to Dest (IPv4 or IPv6).
   procedure Send_To
     (Dest   : Endpoint;
      Data   : Datagram;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Data.Length > 0;

   --  Receive a UDP datagram with a millisecond timeout.
   procedure Receive_From
     (From       : out Endpoint;
      Data       : out Datagram;
      Timeout_Ms : Positive;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => (if Status /= Ok then Data.Length = 0);

   --  Wait via kqueue(2) for socket readability up to Timeout_Ms (0 = immediate poll).
   procedure Wait_Readable
     (Timeout_Ms : Natural;
      Readable   : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network);

   --  Non-blocking single-datagram receive for event-driven batch draining after Wait_Readable.
   procedure Receive_Nonblock
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => (if not Got_Packet or else Status /= Ok then Data.Length = 0);

   --  Send UDP datagram with explicit IPv4/IPv6 ECN marking (ECT(0)/Not-ECT).
   procedure Send_To_ECN
     (Dest   : Endpoint;
      Data   : Datagram;
      Tx_ECN : ECN_Codepoint;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Data.Length > 0;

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

   --  Send up to Max_TX_Batch UDP packets in a single batched C call.
   procedure Send_Batch_ECN
     (Items  : TX_Batch_Array;
      Count  : TX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => (for all I in 1 .. Count => Items (I).Pkt.Length > 0);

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

   --  Drain up to Max_RX_Batch non-blocking UDP packets into Items in one C call.
   procedure Receive_Batch_ECN
     (Items  : in out RX_Batch_Array;
      Count  : out RX_Batch_Count;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => (if Status = Ok then
                  (for all I in 1 .. Count => Items (I).Pkt.Length > 0));

   --  Receive a non-blocking UDP datagram along with kernel-reported RX ECN codepoint.
   procedure Receive_Nonblock_ECN
     (From       : out Endpoint;
      Data       : out Datagram;
      Got_Packet : out Boolean;
      Out_ECN    : out ECN_Codepoint;
      Status     : out Status_Code)
   with
     Global => (In_Out => Network),
     Post   => (if not Got_Packet or else Status /= Ok then Data.Length = 0
                else Data.Length > 0);

   --  Close the active UDP socket if open.
   procedure Close with
     Global => (In_Out => Network);

   --  Returns True if "--reuseport" was passed (enables kernel SO_REUSEPORT multi-worker fanout).
   function CLI_Reuse_Port return Boolean with
     Global => null;

   --  Returns "--workers <1..4>" count (default 1; >1 enables sharded multi-core worker pool).
   function CLI_Workers return Positive with
     Global => null,
     Post   => CLI_Workers'Result <= 4;

   --  Returns True if "--ipv6" was passed among CLI arguments.
   function CLI_Use_IPv6 return Boolean with
     Global => null;

   --  Returns True if "--retry" was passed (enables stateless RFC 9000 Retry on all Initials).
   function CLI_Force_Retry return Boolean with
     Global => null;

   --  Returns True if "--p256" was passed (selects built-in ECDSA P-256 WebPKI certificate).
   function CLI_Use_P256 return Boolean with
     Global => null;

   --  Returns True if "--dev-cert" was explicitly passed to allow bundled demo certificates/keys.
   function CLI_Dev_Cert return Boolean with
     Global => null;

   --  Explicit CLI credential flag presence checks (fail closed when load fails).
   function CLI_Has_Cert return Boolean with
     Global => null;

   function CLI_Has_Key return Boolean with
     Global => null;

   function CLI_Has_Client_CA return Boolean with
     Global => null;

   function CLI_Has_OCSP return Boolean with
     Global => null;

   function CLI_SNI_Count return Natural with
     Global => null;

   function CLI_Has_Client_CA_Flag return Boolean with
     Global => null;

   function CLI_Has_Bind return Boolean with
     Global => null;

   function CLI_Has_Port return Boolean with
     Global => null;

   --  Set process exit status to Failure (1) before exiting from an error path.
   procedure Set_Process_Failure with
     Global => (In_Out => Network);

   --  Load optional client trust anchor (--ca <path>, PEM/DER) and expected hostname (--host <name>).
   procedure Load_Client_CA_Or_Pinned
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then Length in 1 .. Buf'Length else Length = 0);

   procedure CLI_Expected_Host
     (Buf      : out Byte_Array;
      Length   : out Natural;
      Has_Host : out Boolean)
   with
     Global => null,
     Pre    => Buf'First = 1 and then Buf'Length = 255,
     Post   => (if Has_Host then Length in 1 .. 255 else Length = 0);

   --  Resolve CLI "--bind <ip>" and "--port <port>" (with defaults 127.0.0.1 / ::1 and 4433).
   procedure CLI_Bind_Config
     (Addr : out IP_Address;
      Port : out Port_Number)
   with
     Global => null;

   --  Load optional external runtime config ("--config <file.properties>") without recompiling.
   --  Preserves Cfg unchanged if the file is absent or fails Is_Valid_Server_Config validation.
   procedure Load_Server_App_Config
     (Cfg       : in out Server_App_Config;
      Bind_Addr : in out IP_Address;
      Has_Bind  : out Boolean;
      Has_Port  : out Boolean;
      Loaded    : out Boolean;
      Ok        : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Server_Config (Cfg),
     Post   => Is_Valid_Server_Config (Cfg);

   --  Install SIGINT/SIGTERM handlers for graceful server drain & shutdown.
   procedure Install_Signal_Handlers with
     Global => (In_Out => Network);

   --  Returns True once SIGINT or SIGTERM has been received.
   procedure Check_Shutdown_Requested (Shutdown : out Boolean) with
     Global => (In_Out => Network);

   --  Returns True (and atomically clears flag) when SIGHUP certificate/config reload is requested.
   procedure Check_Reload_Requested (Reload : out Boolean) with
     Global => (In_Out => Network);

   --  Fill Buf with cryptographically secure random bytes via kernel CSPRNG (arc4random_buf).
   procedure Random_Bytes_OS
     (Buf    : out Byte_Array;
      Status : out Status_Code)
   with
     Global => (In_Out => Network),
     Pre    => Buf'Length > 0 and then Buf'Length <= 256;

   --  Read monotonic wall-clock time in milliseconds (for idle timeouts, PTO, RTT).
   procedure Monotonic_Time_Ms (Now_Ms : out U64) with
     Global => (In_Out => Network);

   --  Optionally load external DER certificate (--cert <path>, up to 2400B) and 32B Ed25519 seed.
   procedure Load_External_Cert
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then Length > 0 and then Length <= Buf'Length else Length = 0);

   procedure Load_External_Key
     (Seed   : out Byte_Array;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Seed'First = 1 and then Seed'Length = 32;

   --  Returns True if "--www <dir>" static file serving root was passed on CLI.
   function CLI_Has_WWW return Boolean with
     Global => null;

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
     Post   => (if Found then Bytes_Read <= Buf'Length else Bytes_Read = 0);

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
     Post   => (if Loaded then Key_Kind in 1 .. 3 and then RSA_Len <= 2600
                else Key_Kind = 0 and then RSA_Len = 0);

   --  Load optional DER OCSP stapled response (--ocsp <path>, up to 1600 B).
   procedure Load_External_OCSP
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length = 1600,
     Post   => (if Loaded then Length in 1 .. 1600 else Length = 0);

   --  Load optional mTLS Client CA anchor (--mtls-ca <path>, PEM or DER up to App_Max_Cert_Size).
   procedure Load_External_Client_CA
     (Buf    : out Byte_Array;
      Length : out Natural;
      Loaded : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => Buf'First = 1 and then Buf'Length <= App_Max_Cert_Size,
     Post   => (if Loaded then Length in 1 .. Buf'Length else Length = 0);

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
                  Host_Len in 1 .. 128
                  and then Cert_Len in 1 .. Cert_Buf'Length
                  and then Key_Kind in 1 .. 3
                  and then RSA_Len <= 2600
                else
                  Host_Len = 0 and then Cert_Len = 0 and then RSA_Len = 0);

end Sparquic.Transport;
