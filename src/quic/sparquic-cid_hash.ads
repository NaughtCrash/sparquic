pragma SPARK_Mode (On);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.Header;     use Sparquic.Header;
with Sparquic.App_Config; use Sparquic.App_Config;

--  Open-addressed O(1) hash bucket helpers for QUIC Connection ID tables.
--  Isolated into its own SPARK unit so 65K-bucket linear probing & tombstone
--  compaction prove independently without inflating Connection_Table VCs.
package Sparquic.CID_Hash with
  SPARK_Mode => On
is
   CID_Hash_Buckets : constant := 65536;
   CID_Hash_Mask    : constant U32 := U32 (CID_Hash_Buckets - 1);
   subtype CID_Bucket_Index is Natural range 0 .. CID_Hash_Buckets - 1;
   subtype CID_Bucket_Pos   is Natural range 0 .. CID_Hash_Buckets;

   Max_Extra_CIDs : constant := 3;
   subtype Extra_CID_Index is Positive range 1 .. Max_Extra_CIDs;
   subtype Alt_Reg_Index   is Positive range 1 .. Max_Extra_CIDs + 1;

   subtype Conn_Idx_Range is Positive range 1 .. App_Max_Connections;
   subtype Conn_Pos_Val   is Natural  range 0 .. App_Max_Connections;

   type Slot_Hash_Array   is array (Conn_Idx_Range) of U32;
   type Slot_Bucket_Array is array (Conn_Idx_Range) of CID_Bucket_Pos;
   type CID_Bucket_Array  is array (CID_Bucket_Index) of Conn_Pos_Val;
   type CID_Tomb_Array    is array (CID_Bucket_Index) of Boolean;
   type Alt_Hash_Matrix   is array (Conn_Idx_Range, Alt_Reg_Index) of U32;
   type Alt_Bucket_Matrix is array (Conn_Idx_Range, Alt_Reg_Index) of CID_Bucket_Pos;

   function CID_Hash32 (DCID : Connection_ID) return U32 with
     Global => null;

   procedure Insert_Bucket_Slot
     (Buckets     : in out CID_Bucket_Array;
      Slot_Bucket : in out Slot_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Start_B     : CID_Bucket_Index)
   with
     Global => null;

   procedure Remove_Bucket_Slot
     (Buckets : in out CID_Bucket_Array;
      Tombs   : in out CID_Tomb_Array;
      B_Pos   : CID_Bucket_Pos;
      Idx     : Conn_Idx_Range)
   with
     Global => null;

   procedure Insert_Alt_Slot
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Alt_CID     : Connection_ID)
   with
     Global => null;

   procedure Clear_Conn_Alt_Buckets
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Alt_Tombs   : in out CID_Tomb_Array;
      Idx         : Conn_Idx_Range)
   with
     Global => null;

end Sparquic.CID_Hash;
