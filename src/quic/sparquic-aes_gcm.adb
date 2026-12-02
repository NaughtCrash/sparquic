pragma SPARK_Mode (On);

package body Sparquic.AES_GCM is

   function Encrypt_Block
     (Key : AES128_Key; Input : AES128_Block) return AES128_Block
   is
      RK : AES_Round_Keys;
   begin
      AES_Expand_Key (Key, RK);
      return AES_ECB_Block (RK, 10, Input);
   end Encrypt_Block;

   function Encrypt_Block_256
     (Key : AES256_Key; Input : AES128_Block) return AES128_Block
   is
      RK : AES_Round_Keys;
   begin
      AES_Expand_Key (Key, RK);
      return AES_ECB_Block (RK, 14, Input);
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
      AES_GCM_Seal_RK (RK, 10, H, Nonce, AAD, Plaintext, Ciphertext, Tag);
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
      AES_GCM_Seal_RK (RK, 14, H, Nonce, AAD, Plaintext, Ciphertext, Tag);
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
      St : Status_Code;
   begin
      AES_Expand (Key, RK, H);
      AES_GCM_Open_RK (RK, 10, H, Nonce, AAD, Ciphertext, Tag, Plaintext, St);
      if St = Ok then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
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
      St : Status_Code;
   begin
      AES_Expand (Key, RK, H);
      AES_GCM_Open_RK (RK, 14, H, Nonce, AAD, Ciphertext, Tag, Plaintext, St);
      if St = Ok then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
   end Open_256;

end Sparquic.AES_GCM;
