pragma SPARK_Mode (Off);

with Interfaces.C;
with System;

package body Sparquic.HW_Crypto is
   use Interfaces.C;

   function C_MLKEM768_Available return int
   with Import => True, Convention => C, External_Name => "quic_mlkem768_available";

   function C_MLKEM768_Encapsulate (Public_Key, Ciphertext, Secret : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_mlkem768_encapsulate";

   function MLKEM768_Available return Boolean is
     (C_MLKEM768_Available = 1);

   procedure MLKEM768_Encapsulate
     (Public_Key : MLKEM768_Public_Key;
      Ciphertext : out MLKEM768_Ciphertext;
      Secret     : out MLKEM768_Secret;
      Success    : out Boolean)
   is
   begin
      Success := C_MLKEM768_Encapsulate
        (Public_Key (1)'Address, Ciphertext (1)'Address, Secret (1)'Address) = 1;
   end MLKEM768_Encapsulate;

   Dummy_Byte : aliased constant Byte := 0;

   procedure C_AES_Expand
     (Key     : System.Address;
      Key_Len : int;
      RK_Out  : System.Address;
      H_Out   : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_aes_expand";

   procedure C_AES_ECB
     (RK     : System.Address;
      NR     : int;
      In_Blk : System.Address;
      Out_B  : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_aes_ecb";

   procedure C_AES_GCM_Seal
     (RK      : System.Address;
      NR      : int;
      H_Ref   : System.Address;
      Nonce   : System.Address;
      AAD     : System.Address;
      AAD_Len : int;
      PT      : System.Address;
      PT_Len  : int;
      CT      : System.Address;
      Tag     : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_aes_gcm_seal";

   function C_AES_GCM_Open
     (RK      : System.Address;
      NR      : int;
      H_Ref   : System.Address;
      Nonce   : System.Address;
      AAD     : System.Address;
      AAD_Len : int;
      CT      : System.Address;
      CT_Len  : int;
      Tag     : System.Address;
      PT      : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_hw_aes_gcm_open";

   procedure C_ChaCha_HP
     (Key    : System.Address;
      Sample : System.Address;
      Mask   : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_chacha_hp";

   procedure C_ChaCha_Poly_Seal
     (Key     : System.Address;
      Nonce   : System.Address;
      AAD     : System.Address;
      AAD_Len : int;
      PT      : System.Address;
      PT_Len  : int;
      CT      : System.Address;
      Tag     : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_chacha_poly_seal";

   function C_ChaCha_Poly_Open
     (Key     : System.Address;
      Nonce   : System.Address;
      AAD     : System.Address;
      AAD_Len : int;
      CT      : System.Address;
      CT_Len  : int;
      Tag     : System.Address;
      PT      : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_hw_chacha_poly_open";

   procedure C_SHA256
     (Data : System.Address;
      Len  : int;
      OutB : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_sha256";

   procedure C_SHA384
     (Data : System.Address;
      Len  : int;
      OutB : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_sha384";

   procedure C_SHA512
     (Data : System.Address;
      Len  : int;
      OutB : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_sha512";

   function C_X25519
     (Scalar : System.Address;
      Point  : System.Address;
      OutK   : System.Address) return int
   with Import => True, Convention => C, External_Name => "quic_hw_x25519";

   procedure C_Ed25519_Pub
     (Seed : System.Address;
      Pub  : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_ed25519_pub";

   procedure C_Ed25519_Sign
     (Seed : System.Address;
      Msg  : System.Address;
      Len  : int;
      Sig  : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_ed25519_sign";

   procedure C_P256_Sign_DER
     (Priv    : System.Address;
      Msg     : System.Address;
      Len     : int;
      Sig     : System.Address;
      Sig_Len : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_p256_sign_der";

   function C_P256_Verify_DER
     (Pub_X   : System.Address;
      Pub_Y   : System.Address;
      Msg     : System.Address;
      Len     : int;
      Sig     : System.Address;
      Sig_Len : int) return int
   with Import => True, Convention => C, External_Name => "quic_hw_p256_verify_der";

   procedure C_RSA_PSS_Sign
     (PKCS8_DER  : System.Address;
      DER_Len    : int;
      Msg        : System.Address;
      Msg_Len    : int;
      Use_SHA384 : int;
      Sig512     : System.Address;
      Sig_Len    : System.Address)
   with Import => True, Convention => C, External_Name => "quic_hw_rsa_pss_sign";

   function C_Verify_Client_MTLS
     (CA_DER       : System.Address;
      CA_Len       : int;
      Cli_Cert_DER : System.Address;
      Cli_Cert_Len : int;
      Sig_Alg      : unsigned_short;
      CV_Msg       : System.Address;
      CV_Msg_Len   : int;
      Sig_Bytes    : System.Address;
      Sig_Len      : int) return int
   with Import => True, Convention => C, External_Name => "quic_hw_verify_client_mtls";

   function C_Verify_Server_Cert_And_Sig
     (CA_DER        : System.Address;
      CA_Len        : int;
      Srv_Cert_DER  : System.Address;
      Srv_Cert_Len  : int;
      Expected_Host : System.Address;
      Host_Len      : int;
      Sig_Alg       : unsigned_short;
      CV_Msg        : System.Address;
      CV_Msg_Len    : int;
      Sig_Bytes     : System.Address;
      Sig_Len       : int) return int
   with Import => True, Convention => C, External_Name => "quic_hw_verify_server_cert_and_sig";

   function C_Validate_Server_Cert_Key_Pair
     (Cert_DER : System.Address;
      Cert_Len : int;
      Key_Kind : int;
      Seed32   : System.Address;
      RSA_DER  : System.Address;
      RSA_Len  : int) return int
   with Import => True, Convention => C, External_Name => "quic_validate_server_cert_key_pair";

   function C_Replay_Check_And_Record
     (Tag16     : System.Address;
      Issued_Ms : Interfaces.Unsigned_64;
      Now_Ms    : Interfaces.Unsigned_64;
      Window_Ms : Interfaces.Unsigned_64) return int
   with Import => True, Convention => C, External_Name => "quic_replay_check_and_record";

   procedure AES_Expand
     (Key    : Byte_Array;
      RK_Out : out AES_Round_Keys;
      H_Out  : out Byte_Array)
   is
   begin
      C_AES_Expand
        (Key (Key'First)'Address,
         int (Key'Length),
         RK_Out (RK_Out'First)'Address,
         H_Out (H_Out'First)'Address);
   end AES_Expand;

   function Spec_AES_RK (Key : Byte_Array) return AES_Round_Keys is
      RK    : AES_Round_Keys;
      H_Tmp : Byte_Array (1 .. 16) := [others => 0];
   begin
      C_AES_Expand
        (Key (Key'First)'Address,
         int (Key'Length),
         RK (RK'First)'Address,
         H_Tmp (1)'Address);
      return RK;
   end Spec_AES_RK;

   function Spec_AES_GCM_H (Key : Byte_Array) return Byte_Array is
      RK  : AES_Round_Keys;
      H_B : Byte_Array (1 .. 16) := [others => 0];
   begin
      C_AES_Expand
        (Key (Key'First)'Address,
         int (Key'Length),
         RK (RK'First)'Address,
         H_B (1)'Address);
      return H_B;
   end Spec_AES_GCM_H;

   function Spec_AES_ECB
     (RK : AES_Round_Keys;
      NR : AES_Rounds;
      B  : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 16) := [others => 0];
   begin
      C_AES_ECB (RK (RK'First)'Address, int (NR), B (B'First)'Address, Res (1)'Address);
      return Res;
   end Spec_AES_ECB;

   procedure Raw_AES_GCM_Seal
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
   begin
      C_AES_GCM_Seal
        (RK (RK'First)'Address,
         int (NR),
         H_Ref (H_Ref'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         PT_Ptr,
         int (Plaintext'Length),
         CT_Ptr,
         Tag (Tag'First)'Address);
   end Raw_AES_GCM_Seal;

   function Spec_AES_GCM_CT
     (RK        : AES_Round_Keys;
      NR        : AES_Rounds;
      H_Ref     : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array) return Byte_Array
   is
      CT  : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Tag : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_AES_GCM_Seal (RK, NR, H_Ref, Nonce, AAD, Plaintext, CT, Tag);
      return CT;
   end Spec_AES_GCM_CT;

   function Spec_AES_GCM_Plain
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   is
      PT  : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      Tag : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_AES_GCM_Seal (RK, NR, H_Ref, Nonce, AAD, Ciphertext, PT, Tag);
      return PT;
   end Spec_AES_GCM_Plain;

   function Spec_AES_GCM_Tag
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   is
      PT   : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      CT_D : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      Tag1 : Byte_Array (1 .. 16) := [others => 0];
      Tag2 : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_AES_GCM_Seal (RK, NR, H_Ref, Nonce, AAD, Ciphertext, PT, Tag1);
      Raw_AES_GCM_Seal (RK, NR, H_Ref, Nonce, AAD, PT, CT_D, Tag2);
      return Tag2;
   end Spec_AES_GCM_Tag;

   pragma Warnings (Off, "formal parameter * is not referenced");
   procedure Lemma_AES_GCM_CTR_Involution
     (RK        : AES_Round_Keys;
      NR        : AES_Rounds;
      H_Ref     : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   is
   begin
      null;
   end Lemma_AES_GCM_CTR_Involution;
   pragma Warnings (On, "formal parameter * is not referenced");

   function Spec_ChaCha_HP_Mask
     (Key    : Byte_Array;
      Sample : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 5) := [others => 0];
   begin
      C_ChaCha_HP (Key (Key'First)'Address, Sample (Sample'First)'Address, Res (1)'Address);
      return Res;
   end Spec_ChaCha_HP_Mask;

   procedure Raw_ChaCha_Poly_Seal
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
   begin
      C_ChaCha_Poly_Seal
        (Key (Key'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         PT_Ptr,
         int (Plaintext'Length),
         CT_Ptr,
         Tag (Tag'First)'Address);
   end Raw_ChaCha_Poly_Seal;

   function Spec_ChaCha_Poly_CT
     (Key       : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array) return Byte_Array
   is
      CT  : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Tag : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_ChaCha_Poly_Seal (Key, Nonce, AAD, Plaintext, CT, Tag);
      return CT;
   end Spec_ChaCha_Poly_CT;

   function Spec_ChaCha_Poly_Plain
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   is
      PT  : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      Tag : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_ChaCha_Poly_Seal (Key, Nonce, AAD, Ciphertext, PT, Tag);
      return PT;
   end Spec_ChaCha_Poly_Plain;

   function Spec_ChaCha_Poly_Tag
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array) return Byte_Array
   is
      PT   : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      CT_D : Byte_Array (1 .. Ciphertext'Length) := [others => 0];
      Tag1 : Byte_Array (1 .. 16) := [others => 0];
      Tag2 : Byte_Array (1 .. 16) := [others => 0];
   begin
      Raw_ChaCha_Poly_Seal (Key, Nonce, AAD, Ciphertext, PT, Tag1);
      Raw_ChaCha_Poly_Seal (Key, Nonce, AAD, PT, CT_D, Tag2);
      return Tag2;
   end Spec_ChaCha_Poly_Tag;

   pragma Warnings (Off, "formal parameter * is not referenced");
   procedure Lemma_ChaCha_Poly_Involution
     (Key       : Byte_Array;
      Nonce     : Byte_Array;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   is
   begin
      null;
   end Lemma_ChaCha_Poly_Involution;
   pragma Warnings (On, "formal parameter * is not referenced");

   function Spec_SHA256 (Norm_Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 32) := [others => 0];
      Ptr : constant System.Address :=
        (if Norm_Data'Length > 0 then Norm_Data (Norm_Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA256 (Ptr, int (Norm_Data'Length), Res (1)'Address);
      return Res;
   end Spec_SHA256;

   pragma Warnings (Off, "formal parameter * is not referenced");
   procedure Lemma_Spec_SHA256_Ext (A, B : Byte_Array) is
   begin
      null;
   end Lemma_Spec_SHA256_Ext;

   procedure Lemma_Spec_AES_Key_Ext (K1, K2 : Byte_Array) is
   begin
      null;
   end Lemma_Spec_AES_Key_Ext;

   procedure Lemma_Spec_AES_ECB_Ext
     (RK1, RK2 : AES_Round_Keys;
      NR       : AES_Rounds;
      B1, B2   : Byte_Array)
   is
   begin
      null;
   end Lemma_Spec_AES_ECB_Ext;

   procedure Lemma_Spec_AES_GCM_Ext
     (RK1, RK2      : AES_Round_Keys;
      NR            : AES_Rounds;
      H1, H2        : Byte_Array;
      N1, N2        : Byte_Array;
      AAD1, AAD2    : Byte_Array;
      Data1, Data2  : Byte_Array)
   is
   begin
      null;
   end Lemma_Spec_AES_GCM_Ext;

   procedure Lemma_Spec_ChaCha_Ext
     (K1, K2       : Byte_Array;
      N1, N2       : Byte_Array;
      AAD1, AAD2   : Byte_Array;
      Data1, Data2 : Byte_Array)
   is
   begin
      null;
   end Lemma_Spec_ChaCha_Ext;
   pragma Warnings (On, "formal parameter * is not referenced");

   function Spec_SHA384 (Norm_Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 48) := [others => 0];
      Ptr : constant System.Address :=
        (if Norm_Data'Length > 0 then Norm_Data (Norm_Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA384 (Ptr, int (Norm_Data'Length), Res (1)'Address);
      return Res;
   end Spec_SHA384;

   function Spec_SHA512 (Norm_Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 64) := [others => 0];
      Ptr : constant System.Address :=
        (if Norm_Data'Length > 0 then Norm_Data (Norm_Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA512 (Ptr, int (Norm_Data'Length), Res (1)'Address);
      return Res;
   end Spec_SHA512;

   function Spec_X25519_Clamped
     (Clamped_Scalar : Byte_Array;
      Point          : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 32) := [others => 0];
      Rc  : int;
      pragma Unreferenced (Rc);
   begin
      Rc := C_X25519
        (Clamped_Scalar (Clamped_Scalar'First)'Address,
         Point (Point'First)'Address,
         Res (1)'Address);
      return Res;
   end Spec_X25519_Clamped;

   function Spec_Ed25519_Pub (Seed : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 32) := [others => 0];
   begin
      C_Ed25519_Pub (Seed (Seed'First)'Address, Res (1)'Address);
      return Res;
   end Spec_Ed25519_Pub;

   function Spec_Ed25519_Sign
     (Seed     : Byte_Array;
      Norm_Msg : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 64) := [others => 0];
      Ptr : constant System.Address :=
        (if Norm_Msg'Length > 0 then Norm_Msg (Norm_Msg'First)'Address else Dummy_Byte'Address);
   begin
      C_Ed25519_Sign (Seed (Seed'First)'Address, Ptr, int (Norm_Msg'Length), Res (1)'Address);
      return Res;
   end Spec_Ed25519_Sign;

   procedure AES_Expand_Key
     (Key    : Byte_Array;
      RK_Out : out AES_Round_Keys)
   is
      H_Tmp : Byte_Array (1 .. 16) := [others => 0];
   begin
      C_AES_Expand
        (Key (Key'First)'Address,
         int (Key'Length),
         RK_Out (RK_Out'First)'Address,
         H_Tmp (1)'Address);
   end AES_Expand_Key;

   function AES_ECB_Block
     (RK : AES_Round_Keys;
      NR : AES_Rounds;
      B  : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 16) := [others => 0];
   begin
      C_AES_ECB (RK (RK'First)'Address, int (NR), B (B'First)'Address, Res (1)'Address);
      return Res;
   end AES_ECB_Block;

   procedure AES_GCM_Seal_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
   begin
      C_AES_GCM_Seal
        (RK (RK'First)'Address,
         int (NR),
         H_Ref (H_Ref'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         PT_Ptr,
         int (Plaintext'Length),
         CT_Ptr,
         Tag (Tag'First)'Address);
   end AES_GCM_Seal_RK;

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
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      RC      : int;
   begin
      RC := C_AES_GCM_Open
        (RK (RK'First)'Address,
         int (NR),
         H_Ref (H_Ref'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         CT_Ptr,
         int (Ciphertext'Length),
         Tag (Tag'First)'Address,
         PT_Ptr);
      if RC = 0 then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
   end AES_GCM_Open_RK;

   function ChaCha_HP_Mask
     (Key    : Byte_Array;
      Sample : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 5) := [others => 0];
   begin
      C_ChaCha_HP (Key (Key'First)'Address, Sample (Sample'First)'Address, Res (1)'Address);
      return Res;
   end ChaCha_HP_Mask;

   procedure ChaCha_Poly_Seal
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
   begin
      C_ChaCha_Poly_Seal
        (Key (Key'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         PT_Ptr,
         int (Plaintext'Length),
         CT_Ptr,
         Tag (Tag'First)'Address);
   end ChaCha_Poly_Seal;

   procedure ChaCha_Poly_Open
     (Key        : Byte_Array;
      Nonce      : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
      AAD_Ptr : constant System.Address :=
        (if AAD'Length > 0 then AAD (AAD'First)'Address else Dummy_Byte'Address);
      CT_Ptr  : constant System.Address :=
        (if Ciphertext'Length > 0 then Ciphertext (Ciphertext'First)'Address else Dummy_Byte'Address);
      PT_Ptr  : constant System.Address :=
        (if Plaintext'Length > 0 then Plaintext (Plaintext'First)'Address else Dummy_Byte'Address);
      RC      : int;
   begin
      RC := C_ChaCha_Poly_Open
        (Key (Key'First)'Address,
         Nonce (Nonce'First)'Address,
         AAD_Ptr,
         int (AAD'Length),
         CT_Ptr,
         int (Ciphertext'Length),
         Tag (Tag'First)'Address,
         PT_Ptr);
      if RC = 0 then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
   end ChaCha_Poly_Open;

   function SHA256_Digest_Bytes (Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 32) := [others => 0];
      Ptr : constant System.Address :=
        (if Data'Length > 0 then Data (Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA256 (Ptr, int (Data'Length), Res (1)'Address);
      return Res;
   end SHA256_Digest_Bytes;

   function SHA384_Digest_Bytes (Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 48) := [others => 0];
      Ptr : constant System.Address :=
        (if Data'Length > 0 then Data (Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA384 (Ptr, int (Data'Length), Res (1)'Address);
      return Res;
   end SHA384_Digest_Bytes;

   function SHA512_Digest_Bytes (Data : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 64) := [others => 0];
      Ptr : constant System.Address :=
        (if Data'Length > 0 then Data (Data'First)'Address else Dummy_Byte'Address);
   begin
      C_SHA512 (Ptr, int (Data'Length), Res (1)'Address);
      return Res;
   end SHA512_Digest_Bytes;

   function X25519_Mult
     (Scalar : Byte_Array;
      Point  : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 32) := [others => 0];
      Rc  : int;
      pragma Unreferenced (Rc);
   begin
      Rc := C_X25519 (Scalar (Scalar'First)'Address, Point (Point'First)'Address, Res (1)'Address);
      return Res;
   end X25519_Mult;

   function Ed25519_Public_Key (Seed : Byte_Array) return Byte_Array is
      Res : Byte_Array (1 .. 32) := [others => 0];
   begin
      C_Ed25519_Pub (Seed (Seed'First)'Address, Res (1)'Address);
      return Res;
   end Ed25519_Public_Key;

   function Ed25519_Sign_Bytes
     (Seed    : Byte_Array;
      Message : Byte_Array) return Byte_Array
   is
      Res : Byte_Array (1 .. 64) := [others => 0];
      Ptr : constant System.Address :=
        (if Message'Length > 0 then Message (Message'First)'Address else Dummy_Byte'Address);
   begin
      C_Ed25519_Sign (Seed (Seed'First)'Address, Ptr, int (Message'Length), Res (1)'Address);
      return Res;
   end Ed25519_Sign_Bytes;

   procedure P256_Sign_DER_Bytes
     (Priv_Key : Byte_Array;
      Msg      : Byte_Array;
      Sig_Buf  : out Byte_Array;
      Sig_Len  : out Natural)
   is
      Ptr : constant System.Address :=
        (if Msg'Length > 0 then Msg (Msg'First)'Address else Dummy_Byte'Address);
      SL  : aliased int := 0;
   begin
      Sig_Buf := [others => 0];
      C_P256_Sign_DER
        (Priv_Key (Priv_Key'First)'Address,
         Ptr,
         int (Msg'Length),
         Sig_Buf (Sig_Buf'First)'Address,
         SL'Address);
      Sig_Len := (if SL > 0 and then SL <= 72 then Natural (SL) else 0);
      if Sig_Len = 0 then
         Sig_Buf := [others => 0];
      end if;
   end P256_Sign_DER_Bytes;

   function P256_Verify_DER_Bytes
     (Pub_X   : Byte_Array;
      Pub_Y   : Byte_Array;
      Msg     : Byte_Array;
      Sig_DER : Byte_Array) return Boolean
   is
      MPtr : constant System.Address :=
        (if Msg'Length > 0 then Msg (Msg'First)'Address else Dummy_Byte'Address);
      SPtr : constant System.Address :=
        (if Sig_DER'Length > 0 then Sig_DER (Sig_DER'First)'Address else Dummy_Byte'Address);
      Rc   : int;
   begin
      Rc := C_P256_Verify_DER
        (Pub_X (Pub_X'First)'Address,
         Pub_Y (Pub_Y'First)'Address,
         MPtr,
         int (Msg'Length),
         SPtr,
         int (Sig_DER'Length));
      return Rc = 1;
   end P256_Verify_DER_Bytes;

   procedure RSA_PSS_Sign_Bytes
     (PKCS8_DER  : Byte_Array;
      Msg        : Byte_Array;
      Use_SHA384 : Boolean;
      Sig_Buf    : out Byte_Array;
      Sig_Len    : out Natural)
   is
      MPtr : constant System.Address :=
        (if Msg'Length > 0 then Msg (Msg'First)'Address else Dummy_Byte'Address);
      SL   : aliased int := 0;
   begin
      Sig_Buf := [others => 0];
      C_RSA_PSS_Sign
        (PKCS8_DER  => PKCS8_DER (PKCS8_DER'First)'Address,
         DER_Len    => int (PKCS8_DER'Length),
         Msg        => MPtr,
         Msg_Len    => int (Msg'Length),
         Use_SHA384 => (if Use_SHA384 then 1 else 0),
         Sig512     => Sig_Buf (Sig_Buf'First)'Address,
         Sig_Len    => SL'Address);
      Sig_Len := (if SL > 0 and then SL <= 512 then Natural (SL) else 0);
      if Sig_Len = 0 then
         Sig_Buf := [others => 0];
      end if;
   end RSA_PSS_Sign_Bytes;

   function Verify_Client_Cert_And_Sig
     (CA_DER       : Byte_Array;
      Cli_Cert_DER : Byte_Array;
      Sig_Alg      : U16;
      CV_Msg       : Byte_Array;
      Sig_Bytes    : Byte_Array) return Boolean
   is
      Rc : int;
   begin
      Rc := C_Verify_Client_MTLS
        (CA_DER       => CA_DER (CA_DER'First)'Address,
         CA_Len       => int (CA_DER'Length),
         Cli_Cert_DER => Cli_Cert_DER (Cli_Cert_DER'First)'Address,
         Cli_Cert_Len => int (Cli_Cert_DER'Length),
         Sig_Alg      => unsigned_short (Sig_Alg),
         CV_Msg       => CV_Msg (CV_Msg'First)'Address,
         CV_Msg_Len   => int (CV_Msg'Length),
         Sig_Bytes    => Sig_Bytes (Sig_Bytes'First)'Address,
         Sig_Len      => int (Sig_Bytes'Length));
      return Rc = 1;
   end Verify_Client_Cert_And_Sig;

   function Verify_Server_Cert_And_Sig
     (CA_DER        : Byte_Array;
      Srv_Cert_DER  : Byte_Array;
      Expected_Host : Byte_Array;
      Sig_Alg       : U16;
      CV_Msg        : Byte_Array;
      Sig_Bytes     : Byte_Array) return Boolean
   is
      Host_Ptr : constant System.Address :=
        (if Expected_Host'Length > 0 then Expected_Host (Expected_Host'First)'Address
         else Dummy_Byte'Address);
      Rc : int;
   begin
      Rc := C_Verify_Server_Cert_And_Sig
        (CA_DER        => CA_DER (CA_DER'First)'Address,
         CA_Len        => int (CA_DER'Length),
         Srv_Cert_DER  => Srv_Cert_DER (Srv_Cert_DER'First)'Address,
         Srv_Cert_Len  => int (Srv_Cert_DER'Length),
         Expected_Host => Host_Ptr,
         Host_Len      => int (Expected_Host'Length),
         Sig_Alg       => unsigned_short (Sig_Alg),
         CV_Msg        => CV_Msg (CV_Msg'First)'Address,
         CV_Msg_Len    => int (CV_Msg'Length),
         Sig_Bytes     => Sig_Bytes (Sig_Bytes'First)'Address,
         Sig_Len       => int (Sig_Bytes'Length));
      return Rc = 1;
   end Verify_Server_Cert_And_Sig;

   function Validate_Server_Cert_And_Key
     (Cert_DER : Byte_Array;
      Key_Kind : Natural;
      Seed32   : Byte_Array;
      RSA_DER  : Byte_Array;
      RSA_Len  : Natural) return Boolean
   is
      Rc : int;
   begin
      Rc := C_Validate_Server_Cert_Key_Pair
        (Cert_DER => Cert_DER (Cert_DER'First)'Address,
         Cert_Len => int (Cert_DER'Length),
         Key_Kind => int (Key_Kind),
         Seed32   => Seed32 (Seed32'First)'Address,
         RSA_DER  => RSA_DER (RSA_DER'First)'Address,
         RSA_Len  => int (RSA_Len));
      return Rc = 1;
   end Validate_Server_Cert_And_Key;

   procedure Check_And_Record_0RTT_Tag
     (Tag16     : Byte_Array;
      Issued_Ms : U64;
      Now_Ms    : U64;
      Window_Ms : U64;
      Accepted  : out Boolean)
   is
      Rc : int;
   begin
      Rc := C_Replay_Check_And_Record
        (Tag16     => Tag16 (Tag16'First)'Address,
         Issued_Ms => Interfaces.Unsigned_64 (Issued_Ms),
         Now_Ms    => Interfaces.Unsigned_64 (Now_Ms),
         Window_Ms => Interfaces.Unsigned_64 (Window_Ms));
      Accepted := (Rc = 1);
   end Check_And_Record_0RTT_Tag;

   function C_RNG_Classify_Result
     (R        : ptrdiff_t;
      Err_Code : int) return int
   with Import => True, Convention => C, External_Name => "quic_rng_classify_result";

   procedure C_Metrics_Reset_Shard
     (Shard_ID    : int;
      Shard_Count : int)
   with Import => True, Convention => C, External_Name => "quic_metrics_reset_shard";

   procedure C_Metrics_Publish_Shard
     (Shard_ID         : int;
      Packets_Rx       : Interfaces.Unsigned_64;
      Packets_Tx       : Interfaces.Unsigned_64;
      Handshakes_Ok    : Interfaces.Unsigned_64;
      Active_Conns     : Interfaces.Unsigned_64;
      Retries_Sent     : Interfaces.Unsigned_64;
      Version_Negs     : Interfaces.Unsigned_64;
      Stateless_Resets : Interfaces.Unsigned_64;
      Replay_Drops     : Interfaces.Unsigned_64;
      Key_Updates      : Interfaces.Unsigned_64;
      PTO_Retransmits  : Interfaces.Unsigned_64;
      Send_Errors      : Interfaces.Unsigned_64)
   with Import => True, Convention => C, External_Name => "quic_metrics_publish_shard";

   procedure C_Metrics_Get_Totals
     (Shard_Count          : int;
      Out_Packets_Rx       : System.Address;
      Out_Packets_Tx       : System.Address;
      Out_Handshakes_Ok    : System.Address;
      Out_Active_Conns     : System.Address;
      Out_Retries_Sent     : System.Address;
      Out_Version_Negs     : System.Address;
      Out_Stateless_Resets : System.Address;
      Out_Replay_Drops     : System.Address;
      Out_Key_Updates      : System.Address;
      Out_PTO_Retransmits  : System.Address;
      Out_Send_Errors      : System.Address)
   with Import => True, Convention => C, External_Name => "quic_metrics_get_totals";

   function Classify_RNG_Result
     (Bytes_Read : Integer;
      Err_Code   : Integer) return Integer
   is
      Rc : int;
   begin
      Rc := C_RNG_Classify_Result (ptrdiff_t (Bytes_Read), int (Err_Code));
      if Rc > 0 then
         return 1;
      elsif Rc = 0 then
         return 0;
      else
         return -1;
      end if;
   end Classify_RNG_Result;

   procedure Reset_Shard_Metrics
     (Shard_ID    : Positive;
      Shard_Count : Positive)
   is
   begin
      C_Metrics_Reset_Shard (int (Shard_ID), int (Shard_Count));
   end Reset_Shard_Metrics;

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
   is
   begin
      C_Metrics_Publish_Shard
        (int (Shard_ID),
         Interfaces.Unsigned_64 (Packets_Rx),
         Interfaces.Unsigned_64 (Packets_Tx),
         Interfaces.Unsigned_64 (Handshakes_Ok),
         Interfaces.Unsigned_64 (Active_Conns),
         Interfaces.Unsigned_64 (Retries_Sent),
         Interfaces.Unsigned_64 (Version_Negs),
         Interfaces.Unsigned_64 (Stateless_Resets),
         Interfaces.Unsigned_64 (Replay_Drops),
         Interfaces.Unsigned_64 (Key_Updates),
         Interfaces.Unsigned_64 (PTO_Retransmits),
         Interfaces.Unsigned_64 (Send_Errors));
   end Publish_Shard_Metrics;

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
   is
      Rx, Tx, Hs, Act, Ret, Vn, Rst, Rep, Ku, Pto, Err :
        aliased Interfaces.Unsigned_64 := 0;
   begin
      C_Metrics_Get_Totals
        (int (Shard_Count),
         Rx'Address,
         Tx'Address,
         Hs'Address,
         Act'Address,
         Ret'Address,
         Vn'Address,
         Rst'Address,
         Rep'Address,
         Ku'Address,
         Pto'Address,
         Err'Address);
      Packets_Rx       := U64 (Rx);
      Packets_Tx       := U64 (Tx);
      Handshakes_Ok    := U64 (Hs);
      Active_Conns     := U64 (Act);
      Retries_Sent     := U64 (Ret);
      Version_Negs     := U64 (Vn);
      Stateless_Resets := U64 (Rst);
      Replay_Drops     := U64 (Rep);
      Key_Updates      := U64 (Ku);
      PTO_Retransmits  := U64 (Pto);
      Send_Errors      := U64 (Err);
   end Get_Global_Metrics_Totals;

end Sparquic.HW_Crypto;
