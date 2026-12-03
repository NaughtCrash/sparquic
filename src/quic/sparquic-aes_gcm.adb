pragma SPARK_Mode (On);

package body Sparquic.AES_GCM is

   function Encrypt_Block
     (Key : AES128_Key; Input : AES128_Block) return AES128_Block
   is
      RK : AES_Round_Keys;
   begin
      AES_Expand_Key (Key, RK);
      Lemma_Spec_AES_ECB_Ext (RK, Spec_AES_RK (Key), 10, Input, Input);
      return Res : constant AES128_Block := AES_ECB_Block (RK, 10, Input) do
         pragma Assert (Res = Spec_AES_ECB (Spec_AES_RK (Key), 10, Input));
      end return;
   end Encrypt_Block;

   function Encrypt_Block_256
     (Key : AES256_Key; Input : AES128_Block) return AES128_Block
   is
      RK : AES_Round_Keys;
   begin
      AES_Expand_Key (Key, RK);
      Lemma_Spec_AES_ECB_Ext (RK, Spec_AES_RK (Key), 14, Input, Input);
      return Res : constant AES128_Block := AES_ECB_Block (RK, 14, Input) do
         pragma Assert (Res = Spec_AES_ECB (Spec_AES_RK (Key), 14, Input));
      end return;
   end Encrypt_Block_256;

   procedure Seal_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : AES128_Block;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   is
   begin
      AES_GCM_Seal_RK (RK, NR, H_Ref, Nonce, AAD, Plaintext, Ciphertext, Tag);
   end Seal_RK;

   procedure Open_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : AES128_Block;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
      St : Status_Code;
   begin
      AES_GCM_Open_RK (RK, NR, H_Ref, Nonce, AAD, Ciphertext, Tag, Plaintext, St);
      if St = Ok then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
   end Open_RK;

   procedure Seal
     (Key        : AES128_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   is
      RK : AES_Round_Keys;
      H  : AES128_Block;
   begin
      AES_Expand (Key, RK, H);
      Seal_RK (RK, 10, H, Nonce, AAD, Plaintext, Ciphertext, Tag);
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 10, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Plaintext), Normalize_Slice (Plaintext));
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 10, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Ciphertext), Normalize_Slice (Ciphertext));
   end Seal;

   procedure Seal_256
     (Key        : AES256_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   is
      RK : AES_Round_Keys;
      H  : AES128_Block;
   begin
      AES_Expand (Key, RK, H);
      Seal_RK (RK, 14, H, Nonce, AAD, Plaintext, Ciphertext, Tag);
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 14, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Plaintext), Normalize_Slice (Plaintext));
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 14, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Ciphertext), Normalize_Slice (Ciphertext));
   end Seal_256;

   procedure Open
     (Key        : AES128_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
      RK : AES_Round_Keys;
      H  : AES128_Block;
   begin
      AES_Expand (Key, RK, H);
      Open_RK (RK, 10, H, Nonce, AAD, Ciphertext, Tag, Plaintext, Status);
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 10, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Ciphertext), Normalize_Slice (Ciphertext));
   end Open;

   procedure Open_256
     (Key        : AES256_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
      RK : AES_Round_Keys;
      H  : AES128_Block;
   begin
      AES_Expand (Key, RK, H);
      Open_RK (RK, 14, H, Nonce, AAD, Ciphertext, Tag, Plaintext, Status);
      Lemma_Spec_AES_GCM_Ext
        (RK, Spec_AES_RK (Key), 14, H, Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (Ciphertext), Normalize_Slice (Ciphertext));
   end Open_256;

   procedure Lemma_AES128_GCM_Roundtrip
     (Key       : AES128_Key;
      Nonce     : GCM_Nonce;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   is
      CT  : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Dec : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Tag : GCM_Tag;
      St  : Status_Code;
   begin
      Seal (Key, Nonce, AAD, Plaintext, CT, Tag);
      Lemma_Spec_AES_GCM_Ext
        (Spec_AES_RK (Key), Spec_AES_RK (Key), 10,
         Spec_AES_GCM_H (Key), Spec_AES_GCM_H (Key),
         Nonce, Nonce, Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (CT),
         Spec_AES_GCM_CT
           (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
            Normalize_Slice (AAD), Normalize_Slice (Plaintext)));
      Lemma_AES_GCM_CTR_Involution
        (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
         Normalize_Slice (AAD), Normalize_Slice (Plaintext));
      Open (Key, Nonce, AAD, CT, Tag, Dec, St);
      pragma Assert (St = Ok);
      pragma Assert (Normalize_Slice (Dec) = Normalize_Slice (Plaintext));
      pragma Assert (for all I in Plaintext'Range => Dec (I) = Plaintext (I));
   end Lemma_AES128_GCM_Roundtrip;

end Sparquic.AES_GCM;
