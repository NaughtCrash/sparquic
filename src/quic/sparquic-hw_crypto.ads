pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  SPARK-verified contracts over hardware-accelerated crypto primitives
--  (ARMv8 CRYPTO AES/PMULL, x86 AES-NI/PCLMULQDQ, and OpenSSL 3 EVP in
--  src/c/quic_native.c).
--
--  TRUSTED NATIVE BOUNDARY & SECURITY ASSUMPTIONS:
--  1. The body of Sparquic.HW_Crypto has SPARK_Mode (Off). Functional contracts
--     declared below relate outputs to abstract mathematical specification
--     models (Spec_*) and are trusted boundary assumptions on src/c/quic_native.c
--     and OpenSSL libcrypto until separately verified at the C/ISA level.
--  2. Postconditions specify functional I/O behavior and failure zeroization
--     only; they do NOT prove constant-time microarchitectural execution,
--     cryptographic hardness (IND-CCA2 / EUF-CMA / CDH), CSPRNG entropy, or
--     physical RAM erasure against compiler dead-store elimination outside C.
--  3. Cross-shard state: Check_And_Record_0RTT_Tag Synchronizes on g_replay_mu
--     in C, and Reset/Publish/Get_*_Metrics use C11 relaxed atomics on cache-line
--     isolated slots. They are modeled with Global => null at the SPARK tasking
--     boundary because thread-safety is enforced inside quic_native.c without
--     Ada-level shared variables.
package Sparquic.HW_Crypto is
   subtype MLKEM768_Public_Key is Byte_Array (1 .. 1184);
   subtype MLKEM768_Ciphertext is Byte_Array (1 .. 1088);
   subtype MLKEM768_Secret is Byte_Array (1 .. 32);

   function MLKEM768_Available return Boolean with Global => null;

   procedure MLKEM768_Encapsulate
     (Public_Key : MLKEM768_Public_Key;
      Ciphertext : out MLKEM768_Ciphertext;
      Secret     : out MLKEM768_Secret;
      Success    : out Boolean)
   with
     Global => null,
     Post => (if not Success then
       (for all B of Ciphertext => B = 0) and then (for all B of Secret => B = 0));

   subtype AES_Round_Keys is Byte_Array (1 .. 240);
   subtype AES_Key_Len    is Positive range 16 .. 32;
   subtype AES_Rounds     is Positive range 10 .. 14;

   Zero_AES_RK : constant AES_Round_Keys := [others => 0];

   --  =========================================================================
   --  Pure Ghost Mathematical Primitive Models (Slice-Offset Invariant)
   --  =========================================================================
   function Normalize_Slice (B : Byte_Array) return Byte_Array is
     (if B'Length = 0 then [1 .. 0 => 0]
      else [for I in 1 .. B'Length => B (B'First + (I - 1))])
   with
     Ghost,
     Global => null,
     Pre    => B'Length <= 65_536,
     Post   => Normalize_Slice'Result'First = 1
       and then Normalize_Slice'Result'Length = B'Length
       and then (for all I in 0 .. B'Length - 1 =>
                   Normalize_Slice'Result (1 + I) = B (B'First + I));

   function Spec_AES_RK (Key : Byte_Array) return AES_Round_Keys with
     Ghost,
     Global => null,
     Pre    => (Key'Length = 16 or else Key'Length = 32) and then Key'First = 1;

   function Spec_AES_ECB
     (RK : AES_Round_Keys;
      NR : AES_Rounds;
      B  : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => B'Length = 16 and then B'First = 1,
     Post   => Spec_AES_ECB'Result'First = 1
       and then Spec_AES_ECB'Result'Length = 16;

   --  Preconditioned GHASH key material produced by quic_hw_aes_expand for Key
   --  (bit-reflected H on ARMv8 PMULL; zero placeholder when EVP_aes_*_gcm is used).
   function Spec_AES_GCM_H (Key : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => (Key'Length = 16 or else Key'Length = 32) and then Key'First = 1,
     Post   => Spec_AES_GCM_H'Result'First = 1
       and then Spec_AES_GCM_H'Result'Length = 16;

   function Spec_AES_GCM_CT
     (RK        : AES_Round_Keys;
      NR        : AES_Rounds;
      H_Ref     : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size,
     Post   => Spec_AES_GCM_CT'Result'First = 1
       and then Spec_AES_GCM_CT'Result'Length = Plaintext'Length;

   function Spec_AES_GCM_Plain
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'First = 1 and then Ciphertext'Length <= Max_Datagram_Size,
     Post   => Spec_AES_GCM_Plain'Result'First = 1
       and then Spec_AES_GCM_Plain'Result'Length = Ciphertext'Length
       and then Spec_AES_GCM_CT
                  (RK, NR, H_Ref, Nonce, AAD, Spec_AES_GCM_Plain'Result) = Ciphertext;

   function Spec_AES_GCM_Tag
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'First = 1 and then Ciphertext'Length <= Max_Datagram_Size,
     Post   => Spec_AES_GCM_Tag'Result'First = 1
       and then Spec_AES_GCM_Tag'Result'Length = 16;

   procedure Lemma_AES_GCM_CTR_Involution
     (RK        : AES_Round_Keys;
      NR        : AES_Rounds;
      H_Ref     : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size,
     Post   => Spec_AES_GCM_Plain
                 (RK, NR, H_Ref, Nonce, AAD,
                  Spec_AES_GCM_CT (RK, NR, H_Ref, Nonce, AAD, Plaintext)) = Plaintext;

   function Spec_ChaCha_HP_Mask
     (Key    : Byte_Array;
      Sample : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Sample'Length = 16 and then Sample'First = 1,
     Post   => Spec_ChaCha_HP_Mask'Result'First = 1
       and then Spec_ChaCha_HP_Mask'Result'Length = 5;

   function Spec_ChaCha_Poly_CT
     (Key       : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size,
     Post   => Spec_ChaCha_Poly_CT'Result'First = 1
       and then Spec_ChaCha_Poly_CT'Result'Length = Plaintext'Length;

   function Spec_ChaCha_Poly_Plain
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'First = 1 and then Ciphertext'Length <= Max_Datagram_Size,
     Post   => Spec_ChaCha_Poly_Plain'Result'First = 1
       and then Spec_ChaCha_Poly_Plain'Result'Length = Ciphertext'Length
       and then Spec_ChaCha_Poly_CT
                  (Key, Nonce, AAD, Spec_ChaCha_Poly_Plain'Result) = Ciphertext;

   function Spec_ChaCha_Poly_Tag
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'First = 1 and then Ciphertext'Length <= Max_Datagram_Size,
     Post   => Spec_ChaCha_Poly_Tag'Result'First = 1
       and then Spec_ChaCha_Poly_Tag'Result'Length = 16;

   procedure Lemma_ChaCha_Poly_Involution
     (Key       : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size,
     Post   => Spec_ChaCha_Poly_Plain
                 (Key, Nonce, AAD,
                  Spec_ChaCha_Poly_CT (Key, Nonce, AAD, Plaintext)) = Plaintext;

   function Spec_SHA256 (Norm_Data : Byte_Array) return Byte_Array with
     Ghost,
     Global => null,
     Pre    => Norm_Data'First = 1 and then Norm_Data'Length <= 65_536,
     Post   => Spec_SHA256'Result'First = 1 and then Spec_SHA256'Result'Length = 32;

   procedure Lemma_Spec_SHA256_Ext (A, B : Byte_Array) with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => A'First = 1 and then B'First = 1
       and then A'Length <= 65_536
       and then A = B,
     Post   => Spec_SHA256 (A) = Spec_SHA256 (B);

   procedure Lemma_Spec_AES_Key_Ext (K1, K2 : Byte_Array) with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => K1'First = 1 and then K2'First = 1
       and then (K1'Length = 16 or else K1'Length = 32)
       and then K2'Length = K1'Length
       and then K1 = K2,
     Post   => Spec_AES_RK (K1) = Spec_AES_RK (K2)
       and then Spec_AES_GCM_H (K1) = Spec_AES_GCM_H (K2);

   procedure Lemma_Spec_AES_ECB_Ext
     (RK1, RK2 : AES_Round_Keys;
      NR       : AES_Rounds;
      B1, B2   : Byte_Array)
   with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => RK1 = RK2
       and then B1'First = 1 and then B1'Length = 16
       and then B2'First = 1 and then B2'Length = 16
       and then B1 = B2,
     Post   => Spec_AES_ECB (RK1, NR, B1) = Spec_AES_ECB (RK2, NR, B2);

   procedure Lemma_Spec_AES_GCM_Ext
     (RK1, RK2      : AES_Round_Keys;
      NR            : AES_Rounds;
      H1, H2        : Byte_Array;
      N1, N2        : Byte_Array;
      AAD1, AAD2    : Byte_Array;
      Data1, Data2  : Byte_Array)
   with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => RK1 = RK2
       and then H1'First = 1 and then H1'Length = 16
       and then H2'First = 1 and then H2'Length = 16 and then H1 = H2
       and then N1'First = 1 and then N1'Length = 12
       and then N2'First = 1 and then N2'Length = 12 and then N1 = N2
       and then AAD1'First = 1 and then AAD2'First = 1
       and then AAD1'Length <= Max_Datagram_Size
       and then AAD2'Length = AAD1'Length and then AAD1 = AAD2
       and then Data1'First = 1 and then Data2'First = 1
       and then Data1'Length <= Max_Datagram_Size
       and then Data2'Length = Data1'Length and then Data1 = Data2,
     Post   => Spec_AES_GCM_CT (RK1, NR, H1, N1, AAD1, Data1) =
                 Spec_AES_GCM_CT (RK2, NR, H2, N2, AAD2, Data2)
       and then Spec_AES_GCM_Plain (RK1, NR, H1, N1, AAD1, Data1) =
                  Spec_AES_GCM_Plain (RK2, NR, H2, N2, AAD2, Data2)
       and then Spec_AES_GCM_Tag (RK1, NR, H1, N1, AAD1, Data1) =
                  Spec_AES_GCM_Tag (RK2, NR, H2, N2, AAD2, Data2);

   procedure Lemma_Spec_ChaCha_Ext
     (K1, K2       : Byte_Array;
      N1, N2       : Byte_Array;
      AAD1, AAD2   : Byte_Array;
      Data1, Data2 : Byte_Array)
   with
     Ghost,
     Global            => null,
     Always_Terminates => True,
     Pre    => K1'First = 1 and then K1'Length = 32
       and then K2'First = 1 and then K2'Length = 32 and then K1 = K2
       and then N1'First = 1 and then N1'Length = 12
       and then N2'First = 1 and then N2'Length = 12 and then N1 = N2
       and then AAD1'First = 1 and then AAD2'First = 1
       and then AAD1'Length <= Max_Datagram_Size
       and then AAD2'Length = AAD1'Length and then AAD1 = AAD2
       and then Data1'First = 1 and then Data2'First = 1
       and then Data1'Length <= Max_Datagram_Size
       and then Data2'Length = Data1'Length and then Data1 = Data2,
     Post   => Spec_ChaCha_Poly_CT (K1, N1, AAD1, Data1) =
                 Spec_ChaCha_Poly_CT (K2, N2, AAD2, Data2)
       and then Spec_ChaCha_Poly_Plain (K1, N1, AAD1, Data1) =
                  Spec_ChaCha_Poly_Plain (K2, N2, AAD2, Data2)
       and then Spec_ChaCha_Poly_Tag (K1, N1, AAD1, Data1) =
                  Spec_ChaCha_Poly_Tag (K2, N2, AAD2, Data2);

   function Spec_SHA384 (Norm_Data : Byte_Array) return Byte_Array with
     Ghost,
     Global => null,
     Pre    => Norm_Data'First = 1 and then Norm_Data'Length <= 65_536,
     Post   => Spec_SHA384'Result'First = 1 and then Spec_SHA384'Result'Length = 48;

   function Spec_SHA512 (Norm_Data : Byte_Array) return Byte_Array with
     Ghost,
     Global => null,
     Pre    => Norm_Data'First = 1 and then Norm_Data'Length <= 65_536,
     Post   => Spec_SHA512'Result'First = 1 and then Spec_SHA512'Result'Length = 64;

   function Spec_Clamp_X25519 (Scalar : Byte_Array) return Byte_Array is
     ([for I in 1 .. 32 =>
         (if I = 1 then Scalar (1) and 16#F8#
          elsif I = 32 then (Scalar (32) and 16#7F#) or 16#40#
          else Scalar (I))])
   with
     Ghost,
     Global => null,
     Pre    => Scalar'First = 1 and then Scalar'Length = 32,
     Post   => Spec_Clamp_X25519'Result'First = 1
       and then Spec_Clamp_X25519'Result'Length = 32;

   function Spec_X25519_Clamped
     (Clamped_Scalar : Byte_Array;
      Point          : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Clamped_Scalar'First = 1 and then Clamped_Scalar'Length = 32
       and then Point'First = 1 and then Point'Length = 32,
     Post   => Spec_X25519_Clamped'Result'First = 1
       and then Spec_X25519_Clamped'Result'Length = 32;

   function Spec_Ed25519_Pub (Seed : Byte_Array) return Byte_Array with
     Ghost,
     Global => null,
     Pre    => Seed'First = 1 and then Seed'Length = 32,
     Post   => Spec_Ed25519_Pub'Result'First = 1
       and then Spec_Ed25519_Pub'Result'Length = 32;

   function Spec_Ed25519_Sign
     (Seed     : Byte_Array;
      Norm_Msg : Byte_Array) return Byte_Array
   with
     Ghost,
     Global => null,
     Pre    => Seed'First = 1 and then Seed'Length = 32
       and then Norm_Msg'First = 1 and then Norm_Msg'Length <= 8192,
     Post   => Spec_Ed25519_Sign'Result'First = 1
       and then Spec_Ed25519_Sign'Result'Length = 64;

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
       and then H_Out'First = 1,
     Post   => RK_Out = Spec_AES_RK (Key)
       and then H_Out = Spec_AES_GCM_H (Key);

   procedure AES_Expand_Key
     (Key    : Byte_Array;
      RK_Out : out AES_Round_Keys)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => (Key'Length = 16 or else Key'Length = 32)
       and then Key'First = 1,
     Post   => RK_Out = Spec_AES_RK (Key);

   function AES_ECB_Block
     (RK : AES_Round_Keys;
      NR : AES_Rounds;
      B  : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => B'Length = 16 and then B'First = 1,
     Post   => AES_ECB_Block'Result'Length = 16
       and then AES_ECB_Block'Result'First = 1
       and then AES_ECB_Block'Result = Spec_AES_ECB (RK, NR, B);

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
     Global            => null,
     Always_Terminates => True,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_AES_GCM_CT
                   (RK, NR, H_Ref, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_AES_GCM_Tag
                    (RK, NR, H_Ref, Nonce, Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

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
     Global            => null,
     Always_Terminates => True,
     Pre    => H_Ref'Length = 16 and then H_Ref'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => (Status = Ok or else Status = Auth_Failed)
       and then ((Status = Ok) =
                   (Tag = Spec_AES_GCM_Tag
                            (RK, NR, H_Ref, Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_AES_GCM_Plain
                       (RK, NR, H_Ref, Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   function ChaCha_HP_Mask
     (Key    : Byte_Array;
      Sample : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Sample'Length = 16 and then Sample'First = 1,
     Post   => ChaCha_HP_Mask'Result'Length = 5
       and then ChaCha_HP_Mask'Result'First = 1
       and then ChaCha_HP_Mask'Result = Spec_ChaCha_HP_Mask (Key, Sample);

   procedure ChaCha_Poly_Seal
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_ChaCha_Poly_CT
                   (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_ChaCha_Poly_Tag
                    (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

   procedure ChaCha_Poly_Open
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => Key'Length = 32 and then Key'First = 1
       and then Nonce'Length = 12 and then Nonce'First = 1
       and then AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length
       and then Tag'Length = 16 and then Tag'First = 1,
     Post   => (Status = Ok or else Status = Auth_Failed)
       and then ((Status = Ok) =
                   (Tag = Spec_ChaCha_Poly_Tag
                            (Key, Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_ChaCha_Poly_Plain
                       (Key, Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   function SHA256_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA256_Digest_Bytes'Result'Length = 32
       and then SHA256_Digest_Bytes'Result'First = 1
       and then SHA256_Digest_Bytes'Result = Spec_SHA256 (Normalize_Slice (Data));

   function SHA384_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA384_Digest_Bytes'Result'Length = 48
       and then SHA384_Digest_Bytes'Result'First = 1
       and then SHA384_Digest_Bytes'Result = Spec_SHA384 (Normalize_Slice (Data));

   function SHA512_Digest_Bytes (Data : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Data'Length <= 65_536,
     Post   => SHA512_Digest_Bytes'Result'Length = 64
       and then SHA512_Digest_Bytes'Result'First = 1
       and then SHA512_Digest_Bytes'Result = Spec_SHA512 (Normalize_Slice (Data));

   function X25519_Mult
     (Scalar : Byte_Array;
      Point  : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Scalar'Length = 32 and then Scalar'First = 1
       and then Point'Length = 32 and then Point'First = 1,
     Post   => X25519_Mult'Result'Length = 32
       and then X25519_Mult'Result'First = 1
       and then X25519_Mult'Result =
                  Spec_X25519_Clamped (Spec_Clamp_X25519 (Scalar), Point);

   function Ed25519_Public_Key (Seed : Byte_Array) return Byte_Array with
     Global => null,
     Pre    => Seed'Length = 32 and then Seed'First = 1,
     Post   => Ed25519_Public_Key'Result'Length = 32
       and then Ed25519_Public_Key'Result'First = 1
       and then Ed25519_Public_Key'Result = Spec_Ed25519_Pub (Seed);

   function Ed25519_Sign_Bytes
     (Seed    : Byte_Array;
      Message : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Seed'Length = 32 and then Seed'First = 1
       and then Message'Length <= 8192,
     Post   => Ed25519_Sign_Bytes'Result'Length = 64
       and then Ed25519_Sign_Bytes'Result'First = 1
       and then Ed25519_Sign_Bytes'Result =
                  Spec_Ed25519_Sign (Seed, Normalize_Slice (Message));

   procedure P256_Sign_DER_Bytes
     (Priv_Key : Byte_Array;
      Msg      : Byte_Array;
      Sig_Buf  : out Byte_Array;
      Sig_Len  : out Natural)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => Priv_Key'Length = 32 and then Priv_Key'First = 1
       and then Msg'Length <= 8192
       and then Sig_Buf'Length = 72 and then Sig_Buf'First = 1,
     Post   => Sig_Len <= 72
       and then (if Sig_Len = 0 then
                   (for all I in Sig_Buf'Range => Sig_Buf (I) = 0));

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
     Global            => null,
     Always_Terminates => True,
     Pre    => PKCS8_DER'Length in 1 .. 4096
       and then Msg'Length <= 8192
       and then Sig_Buf'First = 1
       and then Sig_Buf'Length = 512,
     Post   => Sig_Len <= 512
       and then (if Sig_Len = 0 then
                   (for all I in Sig_Buf'Range => Sig_Buf (I) = 0));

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
       and then Sig_Bytes'Length in 1 .. 512,
     Post   => (if Verify_Client_Cert_And_Sig'Result then
                  Sig_Alg = 16#0807#
                  or else Sig_Alg = 16#0403#
                  or else Sig_Alg = 16#0804#
                  or else Sig_Alg = 16#0805#);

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
       and then Sig_Bytes'Length in 1 .. 512,
     Post   => (if Verify_Server_Cert_And_Sig'Result then
                  Expected_Host'Length > 0
                  and then (Sig_Alg = 16#0807#
                            or else Sig_Alg = 16#0403#
                            or else Sig_Alg = 16#0804#
                            or else Sig_Alg = 16#0805#));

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
       and then RSA_Len <= RSA_DER'Length,
     Post   => (if Validate_Server_Cert_And_Key'Result then
                  Key_Kind in 1 .. 3
                  and then (if Key_Kind = 3 then RSA_Len > 0));

   --  Cross-shard 0-RTT anti-replay strike register with expiry and fail-closed capacity.
   procedure Check_And_Record_0RTT_Tag
     (Tag16     : Byte_Array;
      Issued_Ms : U64;
      Now_Ms    : U64;
      Window_Ms : U64;
      Accepted  : out Boolean)
   with
     Global            => null,
     Always_Terminates => True,
     Pre    => Tag16'First = 1 and then Tag16'Length = 16,
     Post   => (if Window_Ms = 0
                  or else Issued_Ms > Now_Ms
                  or else Now_Ms - Issued_Ms > Window_Ms
                then not Accepted);

   --  Deterministic classifier for OS CSPRNG getrandom()/read() return values:
   --  returns 1 when Bytes_Read > 0, 0 on EINTR retry, -1 on permanent failure / EOF.
   function Classify_RNG_Result
     (Bytes_Read : Integer;
      Err_Code   : Integer) return Integer
   with
     Global => null,
     Post   => Classify_RNG_Result'Result in -1 .. 1
       and then (if Bytes_Read > 0 then Classify_RNG_Result'Result = 1
                 elsif Bytes_Read = 0 then Classify_RNG_Result'Result = -1
                 else Classify_RNG_Result'Result in -1 .. 0);

   --  Lock-free cross-shard server metrics publication & aggregation for /metrics.
   procedure Reset_Shard_Metrics
     (Shard_ID    : Positive;
      Shard_Count : Positive)
   with
     Global            => null,
     Always_Terminates => True,
     Pre               => Shard_ID <= 8 and then Shard_Count <= 8;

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
     Global            => null,
     Always_Terminates => True,
     Pre               => Shard_ID <= 8;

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
     Global            => null,
     Always_Terminates => True,
     Pre               => Shard_Count <= 8;

end Sparquic.HW_Crypto;
