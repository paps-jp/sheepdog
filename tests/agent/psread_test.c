/* What in a PowerShell script runs, and what is only text (src/psread.c): examples, broken scripts,
 * the time it takes; and real scripts, held against what PowerShell itself says of them.
 * Usage: psread_test [<folder>] - pairs that scripts\vm-psread.ps1 made: N.txt (UTF-16) and N.map
 * (a line for each thing PowerShell found: what, from, to). Nothing is run here: the scripts are only read. */
#include <windows.h>
#include "../../src/psread.c"
#include "t.h"

static unsigned char g_k[SD_PS_MAX + 16];

/* every letter of `what` (where it comes first) is `kind` */
static int is(const wchar_t* s, const wchar_t* what, int kind) {
    const wchar_t* at = wcsstr(s, what);
    size_t i;
    if (!at || !sd_ps_read(s, wcslen(s), 0, g_k)) return 0;
    for (i = 0; i < wcslen(what); i++) if ((g_k[at - s + i] & ~SD_PS_SKIP) != kind) return 0;
    return 1;
}
#define IS(s, what, kind, why) CHECK(is(s, what, kind), "%s", why)
static int text(const wchar_t* s, int upto, const wchar_t* want) {
    wchar_t out[2000];
    sd_ps_read(s, wcslen(s), 0, g_k);
    sd_ps_text(s, wcslen(s), g_k, upto, out, 2000);
    if (wcscmp(out, want)) printf("        '%ls'\n", out);
    return wcscmp(out, want) == 0;
}
#define X L"Win32_Bad"

/* ---- real scripts ---- */
static wchar_t* load(const char* path, size_t* n) {
    FILE* f = fopen(path, "rb");
    long len;
    char* b;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); len = ftell(f); fseek(f, 0, SEEK_SET);
    b = (char*)calloc((size_t)len + 4, 1);
    if (b) *n = fread(b, 1, (size_t)len, f) / 2;
    fclose(f);
    return (wchar_t*)b;
}
static void real(const char* dir) {
    char find[600], path[900];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    long long files = 0, letters = 0, wrong = 0, wrongfiles = 0, unread = 0, asnote = 0, astext = 0, unmarked = 0, sum[5] = { 0 };
    int shown = 0;
    LARGE_INTEGER t0, t1, hz;
    double sec = 0, worst = 0;
    QueryPerformanceFrequency(&hz);
    snprintf(find, sizeof find, "%s\\*.txt", dir);
    if ((h = FindFirstFileA(find, &fd)) == INVALID_HANDLE_VALUE) { SKIP("no real scripts in %s", dir); return; }
    do {
        size_t n = 0, i, a, b, here = 0;
        char kind;
        wchar_t* s;
        char* want;
        FILE* m;
        double took;
        int ok;
        snprintf(path, sizeof path, "%s\\%s", dir, fd.cFileName);
        if ((s = load(path, &n)) == NULL || n > SD_PS_MAX) { free(s); continue; }
        want = (char*)malloc(n + 1); memset(want, ' ', n + 1);
        strcpy(strrchr(path, '.'), ".map");
        if ((m = fopen(path, "r")) == NULL) { free(s); free(want); continue; }
        while (fscanf(m, " %c %zu %zu", &kind, &a, &b) == 3) if (a <= b && b <= n) memset(want + a, kind == '-' ? ' ' : kind, b - a);
        fclose(m);
        QueryPerformanceCounter(&t0);
        ok = sd_ps_read(s, n, 0, g_k);
        QueryPerformanceCounter(&t1);
        took = (double)(t1.QuadPart - t0.QuadPart) / hz.QuadPart; sec += took; if (took > worst) worst = took;
        files++; letters += (long long)n;
        if (!ok) { unread++; if (shown < 60) { printf("        %s: not read to its end\n", fd.cFileName); shown++; } }
        else for (i = 0; i < n; i++) {
            int k = g_k[i] & ~SD_PS_SKIP, got = k == SD_PS_NOTE ? 'c' : k == SD_PS_RUN ? ' ' : 's';
            sum[k]++;
            if (want[i] == '*' || iswspace(s[i]) || got == want[i]) continue;
            here++;
            if (got == 'c') asnote++; else if (got == 's') astext++; else unmarked++;
            if (here == 1 && shown < 60) {
                size_t c = i > 50 ? i - 50 : 0; wchar_t t[130]; size_t q;
                wcsncpy(t, s + c, 110); t[110] = 0;
                for (q = 0; t[q]; q++) if (t[q] < 32 || t[q] > 126) t[q] = '~';
                printf("        %s at %zu: '%c' where PowerShell has '%c':  %ls\n", fd.cFileName, i, got, want[i], t); shown++;
            }
        }
        wrong += (long long)here; wrongfiles += here > 0;
        free(s); free(want);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    printf("  note  %lld scripts, %lld letters, %.0f ms in all, %.1f ms the longest; run %lld, handed over %lld, kept %lld, written %lld, notes %lld\n",
           files, letters, sec * 1000, worst * 1000, sum[0], sum[1], sum[2], sum[3], sum[4]);
    printf("  note  not read %lld; letters not as PowerShell has them %lld in %lld scripts (taken for a note %lld, for a text %lld, for a word %lld)\n", unread, wrong, wrongfiles, asnote, astext, unmarked);
    CHECK(files > 0 && unread == 0, "every one is read to its end");
    CHECK(asnote + astext == 0, "nothing is taken for less than PowerShell has it");
    CHECK(unmarked * 50000 <= letters, "...and hardly anything for more");
}

int main(int argc, char** argv) {
    size_t i, n;
    wchar_t* big;
    int bad;
    LARGE_INTEGER t0, t1, hz;
    double worst = 0;

    /* ---- what runs, what is handed over ---- */
    IS(L"Get-WmiObject Win32_Bad", X, SD_PS_RUN, "a bare word");
    IS(L"Get-WmiObject 'Win32_Bad'", X, SD_PS_ARG, "an argument in quotes");
    IS(L"(Get-WmiObject -Class \"Win32_Bad\").Delete()", X, SD_PS_ARG, "...in a bracket, with its name");
    IS(L"& 'Win32_Bad' 1", X, SD_PS_ARG, "& 'name'");
    IS(L". \"Win32_Bad\"", X, SD_PS_ARG, ". 'name'");
    IS(L"Add-Type @'\nclass Win32_Bad {}\n'@", X, SD_PS_ARG, "Add-Type and a program in a text");
    IS(L"[X.Y]::Run('Win32_Bad')", X, SD_PS_ARG, "a call");
    IS(L"'Win32_Bad' | ForEach-Object { gwmi $_ }", X, SD_PS_ARG, "a text that goes to a command");
    IS(L"@'\nWin32_Bad\n'@ | python -", X, SD_PS_ARG, "a long text that goes to a program");
    IS(L"\"$(gwmi Win32_Bad)\"", X, SD_PS_RUN, "a command in a text");
    IS(L"Write-Host \"a $(gwmi 'Win32_Bad') b\"", X, SD_PS_ARG, "...with its argument, though the text is only shown");
    IS(L"\"it is: $(\"Win32_Bad\")\"", X, SD_PS_WRITTEN, "a text in a text");
    IS(L"function f { 'Win32_Bad' }; gwmi (f)", X, SD_PS_ARG, "what a function gives back");
    IS(L"gwmi (& { 'Win32_Bad' })", X, SD_PS_ARG, "what a block gives back");
    IS(L"gwmi (echo 'Win32_Bad')", X, SD_PS_ARG, "echo in a bracket");
    IS(L"echo 'Win32_Bad' | % { gwmi $_ }", X, SD_PS_ARG, "echo to a command");
    IS(L"$a.'Win32_Bad'()", X, SD_PS_ARG, "the name of a member in quotes");
    IS(L"cmd /c \"Win32_Bad\"", X, SD_PS_ARG, "an argument of a program");
    IS(L"if ($n -eq 'Win32_Bad') { 1 }", X, SD_PS_ARG, "a text that is compared (it stays the stronger one)");

    /* ---- through a variable ---- */
    IS(L"$c = 'Win32_Bad'; Get-WmiObject $c", X, SD_PS_ARG, "through a variable");
    IS(L"$c = 'Win32_Bad'\nif ($x) {\n gwmi $c\n}", X, SD_PS_ARG, "...into a block");
    IS(L"$C = 'Win32_Bad'; gwmi $script:c", X, SD_PS_ARG, "...with a scope, in other letters");
    IS(L"$c = 'Win32_Bad'; gwmi ${c}", X, SD_PS_ARG, "...${c}");
    IS(L"$c = 'Win32_Bad'; $d = $c; $e = \"x $d\"; gwmi $e", X, SD_PS_ARG, "...through three");
    IS(L"$c = 'Win32_Bad'; $c | % { gwmi $_ }", X, SD_PS_ARG, "...down a pipe");
    IS(L"$h = @{ Class = 'Win32_Bad' }; gwmi @h", X, SD_PS_ARG, "...@h");
    IS(L"$h = @{}\n$h.Class = 'Win32_Bad'\ngwmi @h", X, SD_PS_ARG, "...$h.Class =");
    IS(L"$a, $c = 'x', 'Win32_Bad'; gwmi $c", X, SD_PS_ARG, "two at once");
    IS(L"$a = $c = 'Win32_Bad'; gwmi $c", X, SD_PS_ARG, "one after the other");
    IS(L"$c = 'x'; $c += 'Win32_Bad'; gwmi $c", X, SD_PS_ARG, "+=");
    IS(L"[string]$c = 'Win32_Bad'; gwmi $c", X, SD_PS_ARG, "with a type");
    IS(L"param([Parameter(Mandatory=$false)][string]$c = 'Win32_Bad')\ngwmi $c", X, SD_PS_ARG, "a parameter");
    IS(L"function f($c = 'Win32_Bad', $d) { gwmi $c }", X, SD_PS_ARG, "a parameter of a function");
    IS(L"foreach ($c in 'a', 'Win32_Bad') { gwmi $c }", X, SD_PS_ARG, "foreach");
    IS(L"foreach ($c in 'a', 'Win32_Bad') { Write-Host $c }", X, SD_PS_WRITTEN, "foreach, only shown");
    IS(L"$c = if ($x) { 'Win32_Bad' } else { 'b' }; gwmi $c", X, SD_PS_ARG, "the value of an if");
    IS(L"$c = if ($x) { 'a' } else { 'b' }\n'Win32_Bad'\ngwmi $c", X, SD_PS_WRITTEN, "...and what stands after it is another statement");
    IS(L"$c = 'Win32_Bad'; iex 'gwmi $c'", X, SD_PS_ARG, "a variable named in a text that is handed over");
    IS(L"$c = 'Win32_Bad'; iex \"gwmi `$c\"", X, SD_PS_ARG, "...`$c");
    IS(L"$c = 'Win32_Bad'; gwmi (Get-Variable c -ValueOnly)", X, SD_PS_ARG, "Get-Variable");
    IS(L"$c = 'Win32_Bad'; gwmi (g`v c).Value", X, SD_PS_ARG, "gv, with a `");
    IS(L"$c = 'Win32_Bad'; gwmi (Get-Content variable:c)", X, SD_PS_ARG, "variable:");
    IS(L"$env:X = 'Win32_Bad'", X, SD_PS_ARG, "$env:");
    IS(L"$function:f = 'Win32_Bad'", X, SD_PS_ARG, "$function:");
    IS(L"$PSDefaultParameterValues = @{ 'gwmi:Class' = 'Win32_Bad' }", X, SD_PS_ARG, "a variable that PowerShell itself uses");
    IS(L"class A { [string]$c = 'Win32_Bad'; [void] R() { gwmi $this.c } }", X, SD_PS_ARG, "a class");
    IS(L"$t = 'Win32_Bad'", X, SD_PS_KEPT, "nothing here uses it");
    IS(L"$t = @'\nWin32_Bad\n'@\n$n = 1", X, SD_PS_KEPT, "...a long text");
    IS(L"$t = 'Win32_Bad'; $u = $t", X, SD_PS_KEPT, "...put into another one");

    /* ---- only written ---- */
    IS(L"'Win32_Bad'", X, SD_PS_WRITTEN, "a text by itself");
    IS(L"echo 'Win32_Bad'", X, SD_PS_WRITTEN, "echo");
    IS(L"Write-Host 'Win32_Bad' -ForegroundColor Red", X, SD_PS_WRITTEN, "Write-Host");
    IS(L"@'\nWin32_Bad\n'@ | Set-Content a.txt -Encoding utf8", X, SD_PS_WRITTEN, "a long text into a file");
    IS(L"Set-Content -Path a.txt -Value 'Win32_Bad'", X, SD_PS_WRITTEN, "Set-Content");
    IS(L"Set-Content a.txt 'Win32_Bad'", X, SD_PS_WRITTEN, "...without names");
    IS(L"$t = @\"\nWin32_Bad $x\n\"@\n[IO.File]::WriteAllText(\"$d\\a.txt\", $t)", X, SD_PS_WRITTEN, "WriteAllText");
    IS(L"$t = 'Win32_Bad'\nSet-Content (Join-Path $d 'a') $t", X, SD_PS_WRITTEN, "a variable into a file");
    IS(L"'Win32_Bad' > a.txt", X, SD_PS_WRITTEN, "> a.txt");
    IS(L"if ($x) { 'Win32_Bad' }", X, SD_PS_WRITTEN, "in an if");
    IS(L"Set-Content 'Win32_Bad' 'x'", X, SD_PS_ARG, "the place of the file is an argument");
    IS(L"Set-Content -Value 'x' -Path 'Win32_Bad'", X, SD_PS_ARG, "...with its name");
    IS(L"'x' > 'Win32_Bad'", X, SD_PS_ARG, "...behind >");
    IS(L"[IO.File]::WriteAllText('Win32_Bad', 'x')", X, SD_PS_ARG, "...of WriteAllText");
    IS(L"gwmi (Set-Content a 'Win32_Bad' -PassThru)", X, SD_PS_ARG, "-PassThru");
    IS(L"Write-Host 'Win32_Bad' -InformationVariable c; gwmi $c", X, SD_PS_ARG, "-InformationVariable");
    IS(L"Write-Output 'Win32_Bad' -OutVariable c; gwmi $c", X, SD_PS_ARG, "-OutVariable");
    IS(L"function Write-Host($c) { gwmi $c }; Write-Host 'Win32_Bad'", X, SD_PS_ARG, "Write-Host with another meaning");
    IS(L"function global:Write-Host($c) { gwmi $c }; Write-Host 'Win32_Bad'", X, SD_PS_ARG, "...global:");
    IS(L"Set-Alias Write-Host gwmi; Write-Host 'Win32_Bad'", X, SD_PS_ARG, "...an alias");
    IS(L"Set-Content function:f 'Win32_Bad'; f", X, SD_PS_ARG, "a file that is a function");
    IS(L"$t = 'Win32_Bad'; Set-Content a $t; gwmi $t", X, SD_PS_ARG, "written and handed over: the stronger one");
    IS(L"'Win32_Bad' | Tee-Object a.txt", X, SD_PS_ARG, "a command we do not know");
    IS(L"clean 'Win32_Bad'", X, SD_PS_ARG, "a command with the name of a keyword");

    /* ---- notes ---- */
    IS(L"# Win32_Bad\nGet-Date", X, SD_PS_NOTE, "a note");
    IS(L"Get-Date <# Win32_Bad #> 1", X, SD_PS_NOTE, "a note in the line");
    IS(L"Get-Date # it's Win32_Bad\n'x'", X, SD_PS_NOTE, "a note with a quote in it");
    IS(L"echo a#b Win32_Bad", X, SD_PS_RUN, "a#b is no note");
    IS(L"echo $a#b Win32_Bad", X, SD_PS_RUN, "$a#b is no note, where it is handed over");
    IS(L"echo a<#b Win32_Bad", X, SD_PS_RUN, "a<#b is no note");
    IS(L"echo $a.b#Win32_Bad", X, SD_PS_NOTE, "$a.b#c is one");
    IS(L"foo -Name:'Win32_Bad'", X, SD_PS_ARG, "-Name:'value'");
    IS(L"Set-Content a.txt 'Win32_Bad' 2>$null", X, SD_PS_WRITTEN, "2>$null");
    IS(L"'#'; gwmi Win32_Bad", X, SD_PS_RUN, "a # in a text");
    IS(L"\"<#\"; gwmi Win32_Bad; \"#>\"", X, SD_PS_RUN, "<# in a text");
    IS(L"$a = 1#Win32_Bad\n", X, SD_PS_NOTE, "a note right behind a value");
    IS(L"`# Win32_Bad", X, SD_PS_RUN, "`# is no note");

    IS(L"!a#b Win32_Bad", X, SD_PS_RUN, "!a#b is a word");
    IS(L"-ErrorAction#b Win32_Bad", X, SD_PS_RUN, "-Name at the beginning too");
    IS(L"[a.b#c]::d('Win32_Bad')", X, SD_PS_ARG, "a # in the name of a type");

    /* ---- the shapes of quotes ---- */
    IS(L"gwmi \x2018Win32_Bad\x2019", X, SD_PS_ARG, "quotes of a word processor");
    IS(L"$t = \x201c a \x201e\x201d Win32_Bad \"\ngwmi $t", X, SD_PS_ARG, "...mixed");
    IS(L"'it''s'; gwmi Win32_Bad", X, SD_PS_RUN, "'' in a text");
    IS(L"\"a`\"b\"; gwmi Win32_Bad", X, SD_PS_RUN, "`\" in a text");
    IS(L"\"\"; gwmi Win32_Bad", X, SD_PS_RUN, "an empty text");
    IS(L"@'\n'@; gwmi Win32_Bad", X, SD_PS_RUN, "an empty long text");
    IS(L"@'\na '@ b\n '@\n'@; gwmi Win32_Bad", X, SD_PS_RUN, "'@ that is not at the beginning of a line");
    IS(L"\"$('a' + \"$('b')\")\"; gwmi Win32_Bad", X, SD_PS_RUN, "texts in texts");
    IS(L"icacls a --% /x 'Win32_Bad\n'x'", X, SD_PS_RUN, "--%");
    CHECK(text(L"G`et-Wmi`Object Win32_`Bad", SD_PS_ARG, L"Get-WmiObject Win32_Bad"), "` in words goes");
    CHECK(text(L"i''ex g\"\"wmi", SD_PS_ARG, L"iex gwmi"), "quotes in words go");
    CHECK(text(L"gwmi ('Win32_' + \"Bad\")", SD_PS_ARG, L"gwmi ('Win32_Bad\")"), "'a' + 'b' is one");
    CHECK(text(L"gwmi ('Win'+('32'+'_')+'Bad')", SD_PS_ARG, L"gwmi ('Win32_Bad')") && text(L"gwmi (('Win')+(('32_')+'Bad'))", SD_PS_ARG, L"gwmi (('Win32_Bad'))"), "...with brackets around some of it");
    CHECK(text(L"gwmi ('Win'<# a #>+<# b #>'32_Bad')", SD_PS_ARG, L"gwmi ('Win32_Bad')"), "...with a note between");
    CHECK(text(L"gwmi \"Win$()32$( )_$(<# #>)Bad\"", SD_PS_ARG, L"gwmi \"Win32_Bad\"") && text(L"gwmi Win$()32_Bad", SD_PS_ARG, L"gwmi Win32_Bad"), "$() is nothing");
    CHECK(text(L"gwmi \"Win$('32')_$('B'+'a')d\"", SD_PS_ARG, L"gwmi \"Win32_Bad\""), "$('a') is a");
    CHECK(text(L"gwmi ('a'+('b','c')+'d')", SD_PS_ARG, L"gwmi ('a'+('b','c')+'d')") && text(L"gwmi ('a'+(b 'c')+'d')", SD_PS_ARG, L"gwmi ('a'+(b 'c')+'d')") && text(L"gwmi ('a') ('b')", SD_PS_ARG, L"gwmi ('a') ('b')"), "...but not what is more than one text");
    CHECK(text(L"gwmi 'a' # b\nWrite-Host 'c'", SD_PS_ARG, L"gwmi 'a'  \nWrite-Host  "), "what is not wanted is a space");
    CHECK(text(L"\"a`nb`$c\"", SD_PS_WRITTEN, L"\"a`nb$c\""), "`n stays");

    /* ---- not to its end ---- */
    CHECK(!sd_ps_read(L"$t = 'x", 7, 0, g_k) && g_k[6] == SD_PS_RUN, "a text without an end: everything runs");
    CHECK(!sd_ps_read(L"# x\n)", 5, 0, g_k) && g_k[0] == SD_PS_RUN && !sd_ps_read(L"(]", 2, 0, g_k) && !sd_ps_read(L"{", 1, 0, g_k) && !sd_ps_read(L"<# a", 4, 0, g_k), "brackets that do not fit, a note without an end");
    CHECK(!sd_ps_read(L"a$(b'\n); 'c'; gwmi Win32_Bad; 'd'", 33, 0, g_k) && g_k[23] == SD_PS_RUN && !sd_ps_read(L"\"$(echo ')')\"", 13, 0, g_k), "a bracket in quotes that PowerShell counts");
    CHECK(!sd_ps_read(L"# a\0b\n\0", 7, 0, g_k), "a 0 in it");
    CHECK(sd_ps_read(L"# n\n$t = 'x", 11, 1, g_k) && g_k[2] == SD_PS_NOTE && g_k[10] == SD_PS_ARG, "only the beginning is here: a note is one, a text may still be used");
    CHECK(sd_ps_read(L"$t = 'x'; if (1) {", 18, 1, g_k) && g_k[6] == SD_PS_ARG, "...also one that was complete");
    {   /* more variables than there is room for, and a long row of them */
        static wchar_t many[400000]; wchar_t* w = many; size_t at, n, v; int i;
        for (i = 0; i < 5000; i++) w += swprintf(w, 40, L"$v%d = %d\n", i, i);
        at = (size_t)(w - many); w += swprintf(w, 80, L"gwmi ('Win32_' + 'Bad')\n$late = 'kept'\n# note"); n = (size_t)(w - many);
        v = (size_t)(wcsstr(many, L"kept") - many);
        CHECK(sd_ps_read(many, n, 0, g_k) && (g_k[at + 14] & SD_PS_SKIP) && g_k[n - 1] == SD_PS_NOTE && g_k[v] == SD_PS_KEPT, "5,000 variables: still read, 'a' + 'b' is one");
        w += swprintf(w, 40, L"\ngwmi $other"); n = (size_t)(w - many);
        CHECK(sd_ps_read(many, n, 0, g_k) && g_k[v] == SD_PS_ARG, "...and one without room that is handed over counts for all of them");
        w = many + swprintf(many, 40, L"$a0 = 'used'\n");
        for (i = 200; i > 0; i--) w += swprintf(w, 40, L"$a%d = $a%d\n", i, i - 1);
        w += swprintf(w, 40, L"gwmi $a200; gwmi ('a' + 'b')"); n = (size_t)(w - many);
        CHECK(sd_ps_read(many, n, 0, g_k) && g_k[8] == SD_PS_ARG && (g_k[n - 4] & SD_PS_SKIP), "200 variables, one from the other");
        w = many; for (i = 1; i <= 200; i++) w += swprintf(w, 40, L"$a%d = $a%d\n", i, i - 1);
        n = (size_t)(w - many); w += swprintf(w, 60, L"$a0 = 'used'\ngwmi $a200"); v = n + 7; n = (size_t)(w - many);
        CHECK(sd_ps_read(many, n, 0, g_k) && g_k[v] == SD_PS_ARG, "...in the other order");
    }
    CHECK(sd_ps_read(L"", 0, 0, g_k) && sd_ps_read(L"\xfeffgci", 4, 0, g_k), "nothing; a mark at the beginning");

    /* ---- anything at all: it ends, and soon (each piece in memory of its own, so that a step too far is seen) ---- */
    {
        static const wchar_t* const BITS[] = { L"'", L"\"", L"@'\n", L"\n'@", L"@\"\n", L"\n\"@", L"$(", L"@(", L"@{", L"(", L")", L"{", L"}", L"[", L"]", L"`", L"$", L"$a", L"${", L"${b}", L"#", L"<#", L"#>", L"\n", L"\r\n",
            L" ", L"=", L"+", L"|", L"&", L"&&", L",", L";", L".", L"::", L"-eq ", L"if", L"else", L"foreach ", L" in ", L"function ", L"param", L"echo ", L"Set-Content ", L" -Value ", L"x", L"1", L"--% ", L">", L"2>&1", L"?.", L"\x2019", L"\x201e", L"\0" };
        unsigned r = 12345;
        int round, ok = 0;
        for (bad = 0, round = 0; round < 200000; round++) {
            wchar_t t[400]; size_t m = 0, want = 1 + (r >> 8) % 40; wchar_t* c; unsigned char* k;
            for (i = 0; i < want; i++) { const wchar_t* b; size_t l; r = r * 1103515245u + 12345u; b = BITS[(r >> 16) % (sizeof BITS / sizeof BITS[0])]; l = *b ? wcslen(b) : 1; memcpy(t + m, b, l * 2); m += l; }
            c = (wchar_t*)malloc(m * 2); k = (unsigned char*)malloc(m);
            memcpy(c, t, m * 2);
            ok += sd_ps_read(c, m, (int)(r >> 20) & 1, k);
            for (i = 0; i < m; i++) if ((k[i] & ~SD_PS_SKIP) > SD_PS_NOTE) bad++;
            free(c); free(k);
        }
        CHECK(bad == 0 && ok > 1000 && HeapValidate(GetProcessHeap(), 0, NULL) && HeapValidate((HANDLE)_get_heap_handle(), 0, NULL), "200,000 scripts made of anything (%d of them can be read)", ok);
    }
    QueryPerformanceFrequency(&hz);
    big = (wchar_t*)malloc(SD_PS_MAX * 2);
    {
        static const wchar_t* const MANY[] = { L"(", L"$(", L"\"$(", L"'", L"${", L"'${", L"\n", L"a\n", L"a\n#b\n", L"$a=$b;$b=$a;", L"$a=1;", L"'x',", L"a|", L"a 'x' ", L"@{a=", L"`", L"$a.b[0]", L"-", L"1", L"#", L"\"a$b", L"foo $x ", L"if(1){}", L"@'", L"get-variabl" };
        size_t w;
        for (w = 0; w < sizeof MANY / sizeof MANY[0] + 1; w++) {
            double s;
            if (w < sizeof MANY / sizeof MANY[0]) for (n = wcslen(MANY[w]), i = 0; i < SD_PS_MAX; i++) big[i] = MANY[w][i % n];
            else for (i = 0; i + 12 <= SD_PS_MAX; i += 12) { wchar_t t[16]; swprintf(t, 16, L"$v%04d=$v%04d", (int)(i / 12) % 3000, (int)(i / 12 + 1) % 3000); t[11] = ';'; memcpy(big + i, t, 24); if (w) big[i + 11] = ';'; }
            QueryPerformanceCounter(&t0);
            sd_ps_read(big, SD_PS_MAX, 1, g_k);
            QueryPerformanceCounter(&t1);
            s = (double)(t1.QuadPart - t0.QuadPart) / hz.QuadPart;
            if (s > worst) worst = s;
            if (s > 0.3) printf("        %.0f ms: a million letters of '%ls'\n", s * 1000, w < sizeof MANY / sizeof MANY[0] ? MANY[w] : L"a chain of variables");
        }
    }
    CHECK(worst < 1.0, "a million letters of the worst kind: %.0f ms", worst * 1000);
    CHECK(!sd_ps_read(big, SD_PS_MAX + 1, 0, g_k), "more than that is not read");
    free(big);

    if (argc > 1) real(argv[1]);
    return FINISH("psread_test");
}
