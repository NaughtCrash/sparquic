pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  SPARK-verified contracts over hardware-accelerated crypto primitives
--  (ARMv8 CRYPTO AES/PMULL + OpenSSL 3 EVP for X25519/Ed25519/ECDSA/ChaCha20/SHA-2).
package Sparquic.HW_Crypto is
   subtype AES_Round_Keys is Byte_Array (1 .. 240);
   subtype AES_Key_Len    is Positive range 16 .. 32;
   subtype AES_Rounds     is Positive range 10 .. 14;

   Zero_AES_RK : constant AES_Round_Keys := [others => 0];

   procedure AES_Expand
     (Key    : Byte_Array;
      RK_Out : out AES_Round_Keys;
      H_Out  : out Byte_Array)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => (Key'Length = 16 or else Key'Length = 32)
       and then Key'First = 1
       and then H_Out'Length = 16
       and then H_Out'First = 1;

   procedure AES_Expand_Key
     (Key    : Byte_Array;
      RK_Out : out AES_Round_Keys)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => (Key'Length = 16 or else Key'Length = 32)
       and then Key'First = 1;

   function AES_ECB_Block
     (RK : AES_Round_Keys;
      NR : AES_Rounds;
      B  : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => B'Length = 16 and then B'First = 1,
     Post   => AES_ECB_Block'Result'Length = 16
       and then AES_ECB_Block'Result'First = 1;

   procedure AES_GCM_Seal_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   with
     Global => null,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length
       and then Tag'Length = 16 and then Tag'First = 1;

   procedure AES_GCM_Open_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   with
     Global => null,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => (Status = Ok or else Status = Auth_Failed)
       and then (if Status /= Ok then
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   function ChaCha_HP_Mask
     (Key    : Byte_Array;
      Sample : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Sample'Length = 16 and then Sample'First = 1,
     Post   => ChaCha_HP_Mask'Result'Length = 5
       and then ChaCha_HP_Mask'Result'First = 1;

   procedure ChaCha_Poly_Seal
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   with
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length
       and then Tag'Length = 16 and then Tag'First = 1;

   procedure ChaCha_Poly_Open
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   with
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => (Status = Ok or else Status = Auth_Failed)
       and then (if Status /= Ok then
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   function SHA256_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA256_Digest_Bytes'Result'Length = 32
       and then SHA256_Digest_Bytes'Result'First = 1;

   function SHA384_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA384_Digest_Bytes'Result'Length = 48
       and then SHA384_Digest_Bytes'Result'First = 1;

   function SHA512_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA512_Digest_Bytes'Result'Length = 64
       and then SHA512_Digest_Bytes'Result'First = 1;

   function X25519_Mult
     (Scalar : Byte_Array;
      Point  : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Scalar'Length = 32 and then Scalar'First = 1
       and then Point'Length = 32 and then Point'First = 1,
     Post   => X25519_Mult'Result'Length = 32
       and then X25519_Mult'Result'First = 1;

   function Ed25519_Public_Key (Seed : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Seed'Length = 32 and then Seed'First = 1,
     Post   => Ed25519_Public_Key'Result'Length = 32
       and then Ed25519_Public_Key'Result'First = 1;

   function Ed25519_Sign_Bytes
     (Seed    : Byte_Array;
      Message : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Seed'Length = 32 and then Seed'First = 1
       and then Message'Length <= 8192,
     Post   => Ed25519_Sign_Bytes'Result'Length = 64
       and then Ed25519_Sign_Bytes'Result'First = 1;

   procedure P256_Sign_DER_Bytes
     (Priv_Key : Byte_Array;
      Msg      : Byte_Array;
      Sig_Buf  : out Byte_Array;
      Sig_Len  : out Natural)
   with
     Global => null,
     Pre    => Priv_Key'Length = 32 and then Priv_Key'First = 1
       and then Msg'Length <= 8192
       and then Sig_Buf'Length = 72 and then Sig_Buf'First = 1,
     Post   => Sig_Len <= 72;

   function P256_Verify_DER_Bytes
     (Pub_X   : Byte_Array;
      Pub_Y   : Byte_Array;
      Msg     : Byte_Array;
      Sig_DER : Byte_Array) return Boolean
   with
     Global => null,
     Pre    => Pub_X'Length = 32 and then Pub_X'First = 1
       and then Pub_Y'Length = 32 and then Pub_Y'First = 1
       and then Msg'Length <= 8192
       and then Sig_DER'Length <= 72;

   --  RSA-PSS (rsa_pss_rsae_sha256 = 0x0804 / sha384 = 0x0805) signature over PKCS#8 DER key.
   procedure RSA_PSS_Sign_Bytes
     (PKCS8_DER  : Byte_Array;
      Msg        : Byte_Array;
      Use_SHA384 : Boolean;
      Sig_Buf    : out Byte_Array;
      Sig_Len    : out Natural)
   with
     Global => null,
     Pre    => PKCS8_DER'Length in 1 .. 4096
       and then Msg'Length <= 8192
       and then Sig_Buf'First = 1
       and then Sig_Buf'Length = 512,
     Post   => Sig_Len <= 512;

   --  Verify client X.509 cert/chain against CA anchor(s) + TLS 1.3 CertificateVerify signature.
   function Verify_Client_Cert_And_Sig
     (CA_DER       : Byte_Array;
      Cli_Cert_DER : Byte_Array;
      Sig_Alg      : U16;
      CV_Msg       : Byte_Array;
      Sig_Bytes    : Byte_Array) return Boolean
   with
     Global => null,
     Pre    => CA_DER'Length in 1 .. 4096
       and then Cli_Cert_DER'Length in 1 .. 8192
       and then CV_Msg'Length in 1 .. 256
       and then Sig_Bytes'Length in 1 .. 512;

   --  Verify server X.509 cert/chain against CA/pinned DER + mandatory identity + CertificateVerify sig.
   function Verify_Server_Cert_And_Sig
     (CA_DER        : Byte_Array;
      Srv_Cert_DER  : Byte_Array;
      Expected_Host : Byte_Array;
      Sig_Alg       : U16;
      CV_Msg        : Byte_Array;
      Sig_Bytes     : Byte_Array) return Boolean
   with
     Global => null,
     Pre    => CA_DER'Length in 1 .. 4096
       and then Srv_Cert_DER'Length in 1 .. 8192
       and then Expected_Host'Length <= 255
       and then CV_Msg'Length in 1 .. 256
       and then Sig_Bytes'Length in 1 .. 512;

   --  Validate that a server X.509 certificate chain is well-formed, currently valid,
   --  chain-linked, and cryptographically matches the loaded private key (Ed25519/P-256/RSA).
   function Validate_Server_Cert_And_Key
     (Cert_DER : Byte_Array;
      Key_Kind : Natural;
      Seed32   : Byte_Array;
      RSA_DER  : Byte_Array;
      RSA_Len  : Natural) return Boolean
   with
     Global => null,
     Pre    => Cert_DER'Length in 1 .. 8192
       and then Seed32'Length = 32
       and then RSA_DER'Length in 1 .. 4096
       and then RSA_Len <= RSA_DER'Length;

   --  Cross-shard 0-RTT anti-replay strike register with expiry and fail-closed capacity.
   procedure Check_And_Record_0RTT_Tag
     (Tag16     : Byte_Array;
      Issued_Ms : U64;
      Now_Ms    : U64;
      Window_Ms : U64;
      Accepted  : out Boolean)
   with
     Global => null,
     Pre    => Tag16'First = 1 and then Tag16'Length = 16;

   --  Deterministic classifier for OS CSPRNG getrandom()/read() return values:
   --  returns 1 when Bytes_Read > 0, 0 on EINTR retry, -1 on permanent failure / EOF.
   function Classify_RNG_Result
     (Bytes_Read : Integer;
      Err_Code   : Integer) return Integer
   with
     Global => null,
     Post   => Classify_RNG_Result'Result in -1 .. 1;

   --  Lock-free cross-shard server metrics publication & aggregation for /metrics.
   procedure Reset_Shard_Metrics
     (Shard_ID    : Positive;
      Shard_Count : Positive)
   with
     Global => null,
     Pre    => Shard_ID <= 8 and then Shard_Count <= 8;

   procedure Publish_Shard_Metrics
     (Shard_ID         : Positive;
      Packets_Rx       : U64;
      Packets_Tx       : U64;
      Handshakes_Ok    : U64;
      Active_Conns     : U64;
      Retries_Sent     : U64;
      Version_Negs     : U64;
      Stateless_Resets : U64;
      Replay_Drops     : U64;
      Key_Updates      : U64;
      PTO_Retransmits  : U64;
      Send_Errors      : U64)
   with
     Global => null,
     Pre    => Shard_ID <= 8;

   procedure Get_Global_Metrics_Totals
     (Shard_Count      : Positive;
      Packets_Rx       : out U64;
      Packets_Tx       : out U64;
      Handshakes_Ok    : out U64;
      Active_Conns     : out U64;
      Retries_Sent     : out U64;
      Version_Negs     : out U64;
      Stateless_Resets : out U64;
      Replay_Drops     : out U64;
      Key_Updates      : out U64;
      PTO_Retransmits  : out U64;
      Send_Errors      : out U64)
   with
     Global => null,
     Pre    => Shard_Count <= 8;

end Sparquic.HW_Crypto;
