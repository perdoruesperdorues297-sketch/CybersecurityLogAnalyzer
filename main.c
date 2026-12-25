
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_EVENTS 1000
#define LINE_LENGTH 256
#define MAX_FAILED_ATTEMPTS 5
#define MEDIUM_RISK_ATTEMPTS 3

/* Struktura qe ruan nje ngjarje sigurie */
typedef struct {
    char timestamp[30];
    char ipAddress[46];
    char username[50];
    char status[20];
} LogEvent;

/* Ruajtja e ngjarjeve ne memorie */
static LogEvent events[MAX_EVENTS];
static int eventCount = 0;

/* Deklarimi i funksioneve */
static void displayMenu(void);
static void clearInputBuffer(void);
static int readLogLine(const char *line, LogEvent *event);
static void loadLogs(void);
static void displayDashboard(void);
static void analyzeLogs(void);
static void viewEvents(void);
static void searchByIP(void);
static void analyzeUsernames(void);
static void generateReport(void);
static int countFailedAttempts(const char *ipAddress);
static int countSuccessfulAttempts(const char *ipAddress);
static int countFailedForUser(const char *username);
static int countSuccessfulLogins(void);
static int countFailedLogins(void);
static int countUniqueIPs(void);
static int countHighRiskIPs(void);
static int isIPChecked(int index);
static int isUsernameChecked(int index);
static const char *getRiskLevel(int failedAttempts);

/* Funksioni kryesor i programit */
int main(void) {
    int choice;

    do {
        displayMenu();
        printf("\nZgjidh nje opsion: ");

        if (scanf("%d", &choice) != 1) {
            printf("Hyrje e pavlefshme. Provo perseri.\n");
            clearInputBuffer();
            continue;
        }

        clearInputBuffer();

        switch (choice) {
            case 1:
                loadLogs();
                break;
            case 2:
                displayDashboard();
                break;
            case 3:
                analyzeLogs();
                break;
            case 4:
                viewEvents();
                break;
            case 5:
                searchByIP();
                break;
            case 6:
                analyzeUsernames();
                break;
            case 7:
                generateReport();
                break;
            case 0:
                printf("\nProgrami u mbyll.\n");
                break;
            default:
                printf("Opsion i pavlefshem. Provo perseri.\n");
        }

    } while (choice != 0);

    return 0;
}

/* Pastron karakteret e mbetura ne hyrjen e tastieres */
static void clearInputBuffer(void) {
    int character;

    while ((character = getchar()) != '\n' && character != EOF) {
    }
}

/* Shfaq menune kryesore */
static void displayMenu(void) {
    printf("\n");
    printf("====================================================\n");
    printf("          CYBERSECURITY LOG ANALYZER\n");
    printf("====================================================\n");
    printf("  1. Ngarko log-et nga skedari\n");
    printf("  2. Shfaq dashboard-in e sigurise\n");
    printf("  3. Analizo IP-te dhe klasifiko rrezikun\n");
    printf("  4. Shfaq te gjitha ngjarjet\n");
    printf("  5. Kerko sipas adreses IP\n");
    printf("  6. Analizo aktivitetin sipas perdoruesit\n");
    printf("  7. Gjenero raport sigurie\n");
    printf("  0. Dil nga programi\n");
    printf("----------------------------------------------------\n");
}

/* Lexon nje rresht ne formatin timestamp|IP|username|status */
static int readLogLine(const char *line, LogEvent *event) {
    char buffer[LINE_LENGTH];
    char *token;

    if (strlen(line) >= sizeof(buffer)) {
        return 0;
    }

    strcpy(buffer, line);

    token = strtok(buffer, "|");
    if (token == NULL || strlen(token) >= sizeof(event->timestamp)) {
        return 0;
    }
    strcpy(event->timestamp, token);

    token = strtok(NULL, "|");
    if (token == NULL || strlen(token) >= sizeof(event->ipAddress)) {
        return 0;
    }
    strcpy(event->ipAddress, token);

    token = strtok(NULL, "|");
    if (token == NULL || strlen(token) >= sizeof(event->username)) {
        return 0;
    }
    strcpy(event->username, token);

    token = strtok(NULL, "|\r\n");
    if (token == NULL || strlen(token) >= sizeof(event->status)) {
        return 0;
    }
    strcpy(event->status, token);

    if (strtok(NULL, "|\r\n") != NULL) {
        return 0;
    }

    if (event->timestamp[0] == '\0' ||
        event->ipAddress[0] == '\0' ||
        event->username[0] == '\0') {
        return 0;
    }

    if (strcmp(event->status, "FAILED") != 0 &&
        strcmp(event->status, "SUCCESS") != 0) {
        return 0;
    }

    return 1;
}

/* Ngarkon ngjarjet nga security.log */
static void loadLogs(void) {
    FILE *file;
    char line[LINE_LENGTH];
    int loaded = 0;
    int skipped = 0;

    file = fopen("security.log", "r");

    if (file == NULL) {
        printf("\nSkedari security.log nuk u gjet.\n");
        printf("Vendose skedarin ne folderin e projektit.\n");
        return;
    }

    eventCount = 0;

    while (fgets(line, sizeof(line), file) != NULL) {
        LogEvent event;

        if (line[0] == '\n' || line[0] == '\r') {
            continue;
        }

        if (eventCount >= MAX_EVENTS) {
            printf("U arrit kufiri maksimal prej %d ngjarjesh.\n",
                   MAX_EVENTS);
            break;
        }

        if (readLogLine(line, &event)) {
            events[eventCount++] = event;
            loaded++;
        } else {
            skipped++;
        }
    }

    if (ferror(file)) {
        printf("Gabim gjate leximit te skedarit.\n");
    }

    fclose(file);

    printf("\n========== REZULTATI I NGARKIMIT ==========\n");
    printf("Ngjarje te vlefshme: %d\n", loaded);
    printf("Rreshta te pavlefshem: %d\n", skipped);
    printf("===========================================\n");
}

/* Numeron hyrjet e deshtuara nga nje IP */
static int countFailedAttempts(const char *ipAddress) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].ipAddress, ipAddress) == 0 &&
            strcmp(events[i].status, "FAILED") == 0) {
            count++;
        }
    }

    return count;
}

/* Numeron hyrjet e suksesshme nga nje IP */
static int countSuccessfulAttempts(const char *ipAddress) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].ipAddress, ipAddress) == 0 &&
            strcmp(events[i].status, "SUCCESS") == 0) {
            count++;
        }
    }

    return count;
}

/* Numeron hyrjet e deshtuara per nje perdorues */
static int countFailedForUser(const char *username) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].username, username) == 0 &&
            strcmp(events[i].status, "FAILED") == 0) {
            count++;
        }
    }

    return count;
}

/* Kthen nivelin e rrezikut sipas numrit te deshtimeve */
static const char *getRiskLevel(int failedAttempts) {
    if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
        return "HIGH";
    }

    if (failedAttempts >= MEDIUM_RISK_ATTEMPTS) {
        return "MEDIUM";
    }

    return "LOW";
}

/* Kontrollon nese IP eshte analizuar me pare */
static int isIPChecked(int index) {
    for (int i = 0; i < index; i++) {
        if (strcmp(events[i].ipAddress, events[index].ipAddress) == 0) {
            return 1;
        }
    }

    return 0;
}

/* Kontrollon nese perdoruesi eshte analizuar me pare */
static int isUsernameChecked(int index) {
    for (int i = 0; i < index; i++) {
        if (strcmp(events[i].username, events[index].username) == 0) {
            return 1;
        }
    }

    return 0;
}

/* Numeron hyrjet e suksesshme */
static int countSuccessfulLogins(void) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].status, "SUCCESS") == 0) {
            count++;
        }
    }

    return count;
}

/* Numeron hyrjet e deshtuara */
static int countFailedLogins(void) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].status, "FAILED") == 0) {
            count++;
        }
    }

    return count;
}

/* Numeron adresat IP unike */
static int countUniqueIPs(void) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (!isIPChecked(i)) {
            count++;
        }
    }

    return count;
}

/* Numeron IP-te qe kalojne pragun e rrezikut te larte */
static int countHighRiskIPs(void) {
    int count = 0;

    for (int i = 0; i < eventCount; i++) {
        if (!isIPChecked(i) &&
            countFailedAttempts(events[i].ipAddress) >=
                MAX_FAILED_ATTEMPTS) {
            count++;
        }
    }

    return count;
}

/* Shfaq permbledhjen kryesore te sigurise */
static void displayDashboard(void) {
    int successful;
    int failed;
    int highRisk;

    if (eventCount == 0) {
        printf("\nNuk ka te dhena. Ngarko fillimisht log-et.\n");
        return;
    }

    successful = countSuccessfulLogins();
    failed = countFailedLogins();
    highRisk = countHighRiskIPs();

    printf("\n");
    printf("====================================================\n");
    printf("                SECURITY DASHBOARD\n");
    printf("====================================================\n");
    printf("  Ngjarje gjithsej       : %d\n", eventCount);
    printf("  Adresa IP unike        : %d\n", countUniqueIPs());
    printf("  Hyrje te suksesshme    : %d\n", successful);
    printf("  Hyrje te deshtuara     : %d\n", failed);
    printf("  IP me rrezik te larte  : %d\n", highRisk);
    printf("----------------------------------------------------\n");

    if (highRisk > 0) {
        printf("  STATUSI: KUJDES - aktivitet per shqyrtim.\n");
    } else if (failed > 0) {
        printf("  STATUSI: Ka hyrje te deshtuara per shqyrtim.\n");
    } else {
        printf("  STATUSI: Nuk u gjet asnje hyrje e deshtuar.\n");
    }

    printf("====================================================\n");
    printf("Klasifikimi bazohet ne rregullat e programit.\n");
}

/* Analizon cdo IP dhe klasifikon nivelin e rrezikut */
static void analyzeLogs(void) {
    int suspiciousIPs = 0;

    if (eventCount == 0) {
        printf("\nNuk ka ngjarje per analizim.\n");
        return;
    }

    printf("\n========== ANALIZA SIPAS ADRESES IP ==========\n");
    printf("%-20s %-12s %-12s %-10s\n",
           "ADRESA IP", "DESHTIME", "SUKSESE", "RREZIK");
    printf("--------------------------------------------------------\n");

    for (int i = 0; i < eventCount; i++) {
        int failed;
        int successful;

        if (isIPChecked(i)) {
            continue;
        }

        failed = countFailedAttempts(events[i].ipAddress);
        successful = countSuccessfulAttempts(events[i].ipAddress);

        printf("%-20.20s %-12d %-12d %-10s\n",
               events[i].ipAddress,
               failed,
               successful,
               getRiskLevel(failed));

        if (failed >= MAX_FAILED_ATTEMPTS) {
            suspiciousIPs++;
        }
    }

    printf("--------------------------------------------------------\n");
    printf("IP me rrezik te larte: %d\n", suspiciousIPs);
    printf("HIGH: %d ose me shume deshtime.\n", MAX_FAILED_ATTEMPTS);
    printf("MEDIUM: %d deri ne %d deshtime.\n",
           MEDIUM_RISK_ATTEMPTS, MAX_FAILED_ATTEMPTS - 1);
    printf("===============================================\n");
}

/* Shfaq te gjitha ngjarjet e ngarkuara */
static void viewEvents(void) {
    if (eventCount == 0) {
        printf("\nNuk ka ngjarje. Ngarko fillimisht skedarin.\n");
        return;
    }

    printf("\n%-20s %-18s %-20s %-10s\n",
           "KOHA", "ADRESA IP", "PERDORUESI", "STATUSI");
    printf("--------------------------------------------------------------------------\n");

    for (int i = 0; i < eventCount; i++) {
        printf("%-20.20s %-18.18s %-20.20s %-10.10s\n",
               events[i].timestamp,
               events[i].ipAddress,
               events[i].username,
               events[i].status);
    }

    printf("\nNgjarje gjithsej: %d\n", eventCount);
}

/* Kerko ngjarjet sipas adreses IP */
static void searchByIP(void) {
    char ipAddress[46];
    int found = 0;

    if (eventCount == 0) {
        printf("\nNgarko fillimisht log-et.\n");
        return;
    }

    printf("\nShkruaj adresen IP: ");

    if (fgets(ipAddress, sizeof(ipAddress), stdin) == NULL) {
        printf("Nuk u lexua adresa IP.\n");
        return;
    }

    ipAddress[strcspn(ipAddress, "\r\n")] = '\0';

    for (int i = 0; i < eventCount; i++) {
        if (strcmp(events[i].ipAddress, ipAddress) == 0) {
            if (!found) {
                printf("\nNgjarjet per IP %s:\n", ipAddress);
            }

            printf("%s | %s | %s | %s\n",
                   events[i].timestamp,
                   events[i].ipAddress,
                   events[i].username,
                   events[i].status);
            found++;
        }
    }

    if (found == 0) {
        printf("Nuk u gjet asnje ngjarje per kete IP.\n");
    } else {
        int failed = countFailedAttempts(ipAddress);

        printf("Ngjarje te gjetura: %d\n", found);
        printf("Deshtime: %d\n", failed);
        printf("Niveli i rrezikut: %s\n", getRiskLevel(failed));
    }
}

/* Analizon numrin e hyrjeve te deshtuara per cdo perdorues */
static void analyzeUsernames(void) {
    int usersWithFailures = 0;

    if (eventCount == 0) {
        printf("\nNgarko fillimisht log-et.\n");
        return;
    }

    printf("\n========== ANALIZA SIPAS PERDORUESIT ==========\n");
    printf("%-25s %-18s %-12s\n",
           "PERDORUESI", "DESHTIME", "RREZIK");
    printf("-------------------------------------------------------\n");

    for (int i = 0; i < eventCount; i++) {
        int failed;

        if (isUsernameChecked(i)) {
            continue;
        }

        failed = countFailedForUser(events[i].username);

        printf("%-25.25s %-18d %-12s\n",
               events[i].username,
               failed,
               getRiskLevel(failed));

        if (failed > 0) {
            usersWithFailures++;
        }
    }

    printf("-------------------------------------------------------\n");
    printf("Perdorues me hyrje te deshtuara: %d\n", usersWithFailures);
    printf("Rezultatet jane tregues per shqyrtim, jo prove sulmi.\n");
}

/* Gjeneron nje raport tekstual te plote */
static void generateReport(void) {
    FILE *file;
    int successful;
    int failed;
    int highRisk;

    if (eventCount == 0) {
        printf("\nNuk ka ngjarje per raportin.\n");
        return;
    }

    file = fopen("security_report.txt", "w");

    if (file == NULL) {
        printf("Gabim: raporti nuk mund te krijohet.\n");
        return;
    }

    successful = countSuccessfulLogins();
    failed = countFailedLogins();
    highRisk = countHighRiskIPs();

    fprintf(file, "CYBERSECURITY LOG ANALYZER\n");
    fprintf(file, "==========================\n\n");
    fprintf(file, "NGJARJE GJITHSEJ: %d\n", eventCount);
    fprintf(file, "ADRESA IP UNIKE: %d\n", countUniqueIPs());
    fprintf(file, "HYRJE TE SUKSESSHME: %d\n", successful);
    fprintf(file, "HYRJE TE DESHTUARA: %d\n", failed);
    fprintf(file, "IP ME RREZIK TE LARTE: %d\n\n", highRisk);

    fprintf(file, "ANALIZA SIPAS ADRESES IP\n");
    fprintf(file, "------------------------\n");

    for (int i = 0; i < eventCount; i++) {
        int failedForIP;
        int successfulForIP;

        if (isIPChecked(i)) {
            continue;
        }

        failedForIP = countFailedAttempts(events[i].ipAddress);
        successfulForIP = countSuccessfulAttempts(events[i].ipAddress);

        fprintf(file,
                "IP: %s | Deshtime: %d | Suksese: %d | Rreziku: %s\n",
                events[i].ipAddress,
                failedForIP,
                successfulForIP,
                getRiskLevel(failedForIP));
    }

    fprintf(file, "\nANALIZA SIPAS PERDORUESIT\n");
    fprintf(file, "-------------------------\n");

    for (int i = 0; i < eventCount; i++) {
        if (isUsernameChecked(i)) {
            continue;
        }

        fprintf(file, "Perdorues: %s | Deshtime: %d | Rreziku: %s\n",
                events[i].username,
                countFailedForUser(events[i].username),
                getRiskLevel(countFailedForUser(events[i].username)));
    }

    fprintf(file, "\nDETAJET E NGJARJEVE\n");
    fprintf(file, "-------------------\n");

    for (int i = 0; i < eventCount; i++) {
        fprintf(file, "%s | %s | %s | %s\n",
                events[i].timestamp,
                events[i].ipAddress,
                events[i].username,
                events[i].status);
    }

    if (fclose(file) != 0) {
        printf("Gabim gjate ruajtjes se raportit.\n");
        return;
    }

    printf("\nRaporti u krijua: security_report.txt\n");
}
