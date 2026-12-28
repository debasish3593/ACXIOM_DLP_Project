page 50103 "SDLP Incident List"
{
    PageType = List;
    SourceTable = "SDLP Incident";
    Caption = 'SmartDLP Incidents';
    ApplicationArea = All;
    UsageCategory = Lists;

    layout
    {
        area(Content)
        {
            repeater(General)
            {
                field("Entry No."; Rec."Entry No.") { ApplicationArea = All; }
                field("Incident Type"; Rec."Incident Type") { ApplicationArea = All; }
                field("User ID"; Rec."User ID") { ApplicationArea = All; }
                field(Description; Rec.Description) { ApplicationArea = All; }
                field(Severity; Rec.Severity) { ApplicationArea = All; }
                field("Created At"; Rec."Created At") { ApplicationArea = All; }
                field(Resolved; Rec.Resolved) { ApplicationArea = All; }
            }
        }
    }
}
