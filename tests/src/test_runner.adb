with Ada.Text_IO;

package body Test_Runner is

   Total_Count  : Natural := 0;
   Passed_Count : Natural := 0;
   Failed_Count : Natural := 0;

   procedure Check (Name : String; Condition : Boolean) is
   begin
      Total_Count := Total_Count + 1;
      if Condition then
         Passed_Count := Passed_Count + 1;
         Ada.Text_IO.Put_Line ("  [PASS] " & Name);
      else
         Failed_Count := Failed_Count + 1;
         Ada.Text_IO.Put_Line ("  [FAIL] " & Name);
      end if;
   end Check;

   procedure Print_Summary is
   begin
      Ada.Text_IO.New_Line;
      Ada.Text_IO.Put_Line
        ("Test Summary:" & Natural'Image (Passed_Count)
         & " /" & Natural'Image (Total_Count) & " passed,"
         & Natural'Image (Failed_Count) & " failed.");
   end Print_Summary;

   function All_Passed return Boolean is
     (Failed_Count = 0 and then Total_Count > 0);

end Test_Runner;
