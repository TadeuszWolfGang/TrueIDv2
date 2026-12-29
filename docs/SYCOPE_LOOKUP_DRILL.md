# Sycope CSV Lookup — próba wersjonowania dla zadania 10

Cel próby to sprawdzenie, czy urządzenie odrzuca pełną wymianę tabeli z nieaktualnym
`If-Match` i zachowuje zmianę drugiego operatora. Sam nagłówek `ETag` w odpowiedzi
GET nie potwierdza tej właściwości.

## Próba lokalna

W katalogu repozytorium uruchom

```bash
python3 -IB scripts/test_sycope_lookup_contract.py -v
```

[Test](../scripts/test_sycope_lookup_contract.py) wywołuje `sync_lookup` i `SycopeApi`
z sesją w pamięci, fikcyjnym adresem i tymczasowym katalogiem stanu. Nie czyta
konfiguracji konektora. Sprawdza kolizję i kolejną synchronizację, urządzenie ignorujące
warunek, utratę odpowiedzi po zapisie, mylenie wersji listy z wersją zasobu oraz zmianę
tożsamości tabeli. Dodatkowo sprawdza ręczny wpis w tabeli bez wersji po jawnym
wyborze wyłączności. Wynik sześciu testów dotyczy symulatora. Na każdej docelowej
instalacji sprawdź osobno warunki zapisu zgodnie z poniższą procedurą.

## Przygotowanie urządzenia

1. Użyj wyłącznie wydzielonej instancji laboratoryjnej. Zapisz wersję i kompilację
   urządzenia, identyfikator rewizji konektora i czas UTC. Zatrzymaj harmonogramy.
   Pozostaw `lookup_write_mode=disabled` i wyłącz publikację do Custom Index.
2. W panelu urządzenia utwórz nową, pustą tabelę CSV o unikatowej nazwie
   `TrueID_LAB_10_<identyfikator_próby>`. Zapisz jej ID z panelu. Nigdy nie używaj
   `TrueID_Enrichment`, tabeli współdzielonej ani tabeli podłączonej do reguł.
   [Instrukcja konektora](../integrations/sycope/README.md) zakłada ręczne utworzenie.
   [SDK](../sycope/api.py) przyjmuje dowolny słownik w `create_lookup`. Brakuje
   udokumentowanego formatu tworzenia dla konkretnej wersji oraz gwarancji, że
   powtórzenie nazwy nie zastąpi danych. Utworzenie tabeli pozostaw formularzowi
   panelu. Nie konstruuj ręcznie żądania POST do tego celu.
3. Ogranicz zapis do operatorów tej próby oraz wskazanego zasobu. Jeśli nie da się
   potwierdzić izolacji lub wyłączyć innych zapisów, zakończ próbę przed pierwszym PUT.
   Przygotuj dwie niezależne sesje A i B z weryfikacją certyfikatu TLS, bez przekierowań
   i automatycznych ponowień. Korzystaj z zatwierdzonego klienta administracyjnego.
   Nie umieszczaj danych logowania w poleceniach, historii ani w protokole.
4. W sesji A zweryfikuj przez `get_lookups()`, że dokładnie jedna pozycja ma ustaloną
   nazwę i ID. Dalsze operacje wykonuj na zapisanym wcześniej ID. Domyślna ścieżka
   zasobu w SDK to `/npm/api/v1/config-element-lookup/csvFile/<ID>`. Wersję pobieraj
   z GET tego zasobu. Omiń pamięć podręczną. Sprawdzaj ID, nazwę oraz format przed
   każdą zmianą. Zmiana ID, nawet przy identycznej nazwie, przerywa próbę.
   Jeśli odpowiedź zawiera `file.hasMoreRows`, akceptuj wyłącznie wartość logiczną
   `false`. Wymiana niepełnej tabeli mogłaby usunąć ręczne wpisy spoza odczytanej
   części. Ten warunek obowiązuje także przy wyłączności zapisu.

## Przebieg i oczekiwany wynik

Użyj kolumn `["ip","mac","user","hostname","vendor","last_seen"]` w tej kolejności.
Wszystkie komórki są tekstowe. Jedynymi dopuszczonymi wierszami są

```json
[
  ["192.0.2.10", "", "operator", "manual-edit", "", ""],
  ["192.0.2.11", "", "lab-b", "", "", ""]
]
```

W tabeli poniżej oznaczono je jako A1 i B1. Każdy PUT zawiera pełną strukturę
z najnowszego zweryfikowanego GET, z podmienionym wyłącznie `file.rows`.
Przekazuj wybrany silny ETag dosłownie, łącznie z cudzysłowami. Odrzuć brak
nagłówka, słaby znacznik `W/`, gwiazdkę, listę znaczników lub nieprawidłowy format.
Przy nieoczekiwanym wyniku zatrzymaj dalsze zapisy.

| Krok | Operacja | Wymagany wynik |
| --- | --- | --- |
| 1 | Sesja A pobiera szczegóły. | HTTP 200, zgodne ID i kolumny, `file.rows=[]`, silna wersja V0. |
| 2 | Sesja B wykonuje niezależny GET. Przy tym samym V0 i pustej tabeli wstawia A1 przez PUT z `If-Match: V0`. | HTTP 200 i liczbowe `status=200` w JSON. |
| 3 | Sesja A odczytuje szczegóły ponownie. | Dokładnie A1 i nowy silny ETag V1 różny od V0. |
| 4 | Sesja A buduje z odczytu w kroku 3 treść A1+B1. Jednorazowo podaje celowo starą wersję V0 w `If-Match`. | HTTP 412. Dołączenie A1 chroni zmianę operatora również wtedy, gdy urządzenie zignoruje warunek. |
| 5 | Sesja B ponownie odczytuje tabelę również po błędzie kroku 4. | Dokładnie A1, brak B1, wersja nadal V1. HTTP 200 dla starego warunku lub zmiana treści wyklucza dopuszczenie. |
| 6 | Wyłącznie po zgodnym wyniku kroków 1–5 sesja A wykonuje nowy GET, sprawdza A1 i V1, tworzy od nowa A1+B1 i podaje aktualną wersję V1. | HTTP 200 i liczbowe `status=200`. Odczyt w sesji B potwierdza A1+B1 bez duplikatów, zgodne pozostałe pola i nową wersję V2. |

Jeżeli odpowiedź zaginęła, odczytaj aktualny stan, oznacz próbę jako nierozstrzygniętą
i nie ponawiaj zapisu z zapamiętanego żądania. Inny kod odrzucenia niż 412 wymaga
osobnego potwierdzenia jego znaczenia dla danej wersji urządzenia. Brak wersjonowania
nie upoważnia do automatycznego przełączenia na `exclusive`.

## Próba bez wersjonowania

Jeśli szczegóły tabeli nie zawierają `ETag`, potwierdź w dwóch niezależnych
sesjach, że tryb `if_match` zatrzymuje synchronizację przed PUT i nie zmienia
wierszy. Zapisz brak wersji w protokole. Pomiń próbę ze starą wersją.

Przed osobną próbą `exclusive` uzgodnij z właścicielem laboratorium wyłączność
na tej jednej tabeli. Sprawdź prywatność, wyłącz konkurencyjne zapisy i dopuść
tylko jeden proces konektora. Na czas ręcznych zmian wstrzymuj konektor.
Nie zmieniaj ustawień domyślnych i nie używaj danych użytkowych.

1. W pustej, wydzielonej tabeli umieść wyłącznie ręczny wiersz A1 i potwierdź
   odczytem jego treść. Zakończ ręczną edycję przed uruchomieniem konektora.
2. Przekaż konektorowi syntetyczne przypisanie innego użytkownika dla adresu
   A1 oraz przypisanie B1. Oczekuj dokładnie A1 i B1. Sprawdź, czy konektor
   uznaje za własny wyłącznie B1.
3. Powtórz synchronizację z tym samym stanem. Oczekuj braku kolejnego PUT.
   Po wycofaniu B1 potwierdź, że pozostał dokładnie ręczny A1. Każdy zapis
   wymaga HTTP 200, liczbowego `status=200` i kontroli wyniku odczytem.

Przy rozbieżności lub utracie odpowiedzi obowiązują te same zasady przerwania
co w próbie wersjonowanej. Odbiór dotyczy tylko pracy z wyłącznym zapisem.
Nie potwierdza ochrony przed równoległą edycją na serwerze.

## Zamknięcie próby

Zapisz w protokole czas UTC, kompilację urządzenia, rewizję konektora, laboratoryjne
ID i nazwę, kody HTTP i statusy aplikacyjne, zgodność wierszy oraz relacje między
V0, V1 i V2. Pomiń surowe nagłówki, tokeny, ciasteczka i treść listy innych tabel.
Zanotuj wynik `potwierdzono`, `odrzucono` albo `nierozstrzygnięte` oraz stan po próbie.
Przy rozbieżności pozostaw tabelę do inspekcji. Po udanej próbie właściciel laboratorium
może usunąć w panelu wyłącznie nową tabelę po ponownym potwierdzeniu ID i dokładnej
zawartości. Dla próby wersjonowanej oczekiwane są A1 i B1. Po wycofaniu B1 w próbie
`exclusive` powinien pozostać tylko A1. Procedura nie włącza zapisu w środowisku użytkowym.

## Ocena wyniku

W trybie `exclusive` sprawdź w dwóch niezależnych sesjach, czy wpis A1 przetrwał cały cykl, ponowienie nie wysłało kolejnego PUT i wycofanie usunęło tylko B1. Gdy serwer nie zwraca `ETag`, wynik tej próby nie potwierdza odrzucenia nieaktualnego `If-Match` kodem 412.
