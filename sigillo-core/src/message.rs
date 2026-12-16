//! Cifratura e decifratura dei messaggi: testo e file binari (immagini).

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;

use anyhow::{Context, Result};

use sequoia_openpgp as openpgp;
use openpgp::crypto::SessionKey;
use openpgp::packet::{Packet, PKESK, SKESK};
use openpgp::parse::stream::{
    DecryptionHelper, DecryptorBuilder, GoodChecksum, MessageLayer, MessageStructure,
    VerificationHelper,
};
use openpgp::parse::{PacketParser, Parse};
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::{Armorer, Encryptor2, LiteralWriter, Message, Signer};
use openpgp::types::{DataFormat, SymmetricAlgorithm};
use openpgp::{Cert, Fingerprint, KeyHandle};

/// Cifra byte grezzi (testo o binario, ad es. un'immagine) per uno o più
/// destinatari, con firma opzionale del mittente.
///
/// `filename`, se presente, viene incorporato nel messaggio OpenPGP stesso
/// (campo standard del pacchetto "dati letterali"): chi decifra lo
/// ritrova come nome suggerito per il file, e il contenuto viene marcato
/// come binario invece che testo. `armor` sceglie tra output ASCII
/// armored (`.asc`, testo puro, ~33% più pesante) e binario compatto
/// (`.gpg`).
pub fn encrypt_bytes(
    sender: &Cert,
    recipients: &[Cert],
    data: &[u8],
    filename: Option<&str>,
    sign: bool,
    armor: bool,
) -> Result<Vec<u8>> {
    let mut sink = Vec::new();
    encrypt_to_writer(sender, recipients, filename, sign, armor, &mut sink, |w| {
        w.write_all(data)?;
        Ok(())
    })?;
    Ok(sink)
}

/// Come [`encrypt_bytes`], ma "a flusso": il contenuto non viene
/// passato tutto insieme ma scritto da `write_body` direttamente nel
/// messaggio OpenPGP mentre si cifra, e il risultato va a `out` (tipicamente
/// un file) invece di accumularsi in memoria. È ciò che permette di
/// cifrare un allegato da centinaia di MB senza tenerne in RAM più di
/// qualche kilobyte alla volta.
pub fn encrypt_to_writer<W: Write + Send + Sync>(
    sender: &Cert,
    recipients: &[Cert],
    filename: Option<&str>,
    sign: bool,
    armor: bool,
    out: W,
    write_body: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let p = &StandardPolicy::new();

    let mut recipient_keys = Vec::new();
    for cert in recipients {
        let mut has_encryption_key = false;
        for ka in cert
            .keys()
            .with_policy(p, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            // Con esponente 1 (o comunque pari) RSA non protegge nulla: la
            // chiave di sessione uscirebbe leggibile, esponendo il messaggio
            // anche agli altri destinatari. Sequoia non lo controlla in cifratura.
            if let openpgp::crypto::mpi::PublicKey::RSA { e, .. } = ka.key().mpis() {
                let e = e.value();
                if e == [1u8] || e.last().is_none_or(|b| b % 2 == 0) {
                    anyhow::bail!(
                        "la chiave di cifratura di questo contatto è difettosa e non protegge i messaggi (fingerprint {})",
                        cert.fingerprint()
                    );
                }
            }
            recipient_keys.push(openpgp::serialize::stream::Recipient::from(ka));
            has_encryption_key = true;
        }
        if !has_encryption_key {
            anyhow::bail!(
                "il contatto non ha una chiave di cifratura valida (fingerprint {})",
                cert.fingerprint()
            );
        }
    }
    if recipient_keys.is_empty() {
        anyhow::bail!("nessun destinatario selezionato");
    }

    let message = Message::new(out);
    let message: Message = if armor {
        Armorer::new(message).build()?
    } else {
        message
    };
    let message = Encryptor2::for_recipients(message, recipient_keys).build()?;

    let message = if sign {
        let signing_keypair = sender
            .keys()
            .secret()
            .with_policy(p, None)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .next()
            .context("la tua identità non ha una chiave di firma valida")?
            .key()
            .clone()
            .into_keypair()
            .context("impossibile usare la tua chiave per firmare")?;
        Signer::new(message, signing_keypair).build()?
    } else {
        message
    };

    let mut literal = LiteralWriter::new(message);
    literal = if let Some(name) = filename {
        literal.filename(name).context("nome file non valido")?.format(DataFormat::Binary)
    } else {
        literal.format(DataFormat::Unicode)
    };
    let mut message = literal.build()?;
    write_body(&mut message)?;
    message.finalize()?;

    Ok(())
}

/// Cifra `plaintext` per uno o più destinatari, con firma opzionale del
/// mittente. Restituisce sempre il messaggio in formato ASCII armored
/// (.asc): per il testo non è prevista alcuna scelta di formato, a
/// differenza delle immagini (vedi [`encrypt_bytes`]).
pub fn encrypt(sender: &Cert, recipients: &[Cert], plaintext: &str, sign: bool) -> Result<String> {
    let bytes = encrypt_bytes(sender, recipients, plaintext.as_bytes(), None, sign, true)?;
    String::from_utf8(bytes).context("errore interno: output cifrato non valido")
}

/// Esito della verifica della firma di un messaggio decifrato.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Il messaggio non era firmato.
    Unsigned,
    /// Firma valida, del titolare del fingerprint indicato.
    Verified(Fingerprint),
    /// Il messaggio conteneva una firma, ma non è stato possibile
    /// verificarla (chiave del mittente sconosciuta, o firma non valida).
    Unverifiable,
}

#[derive(Debug, Clone)]
pub struct DecryptedMessage {
    pub plaintext: String,
    pub signature: SignatureStatus,
}

/// Come [`DecryptedMessage`], ma per contenuto binario (es. un'immagine):
/// niente conversione a testo, e il nome file originale se il mittente lo
/// aveva incluso (impostato automaticamente da [`encrypt_bytes`]).
#[derive(Debug, Clone)]
pub struct DecryptedBytes {
    pub data: Vec<u8>,
    pub filename: Option<String>,
    pub signature: SignatureStatus,
}

/// Errore per un input senza strato di cifratura (solo testo o solo firmato).
const NOT_ENCRYPTED: &str = "questo messaggio NON è cifrato, quindi Sigillo non lo apre: chiunque lo abbia intercettato può averlo letto, e la sola firma non lo nasconde. Chiedi al mittente di inviartelo cifrato";

/// Perché il decifratore non è riuscito nemmeno ad aprire il messaggio.
fn open_error(found_matching_key: bool, not_encrypted: bool) -> anyhow::Error {
    anyhow::anyhow!(if found_matching_key {
        "impossibile decifrare il messaggio: la chiave corrisponde ma il contenuto sembra danneggiato"
    } else if not_encrypted {
        NOT_ENCRYPTED
    } else {
        "questo messaggio non è indirizzato a te: nessuna delle tue chiavi corrisponde"
    })
}

struct Helper<'a> {
    identity: &'a Cert,
    contacts: &'a [Cert],
    found_matching_key: Rc<RefCell<bool>>,
    /// Vero solo dopo che una nostra chiave ha aperto davvero lo strato
    /// cifrato. Il decifratore di Sequoia accetta anche messaggi che non
    /// ne hanno uno: vanno rifiutati prima di consegnare un solo byte.
    decrypted: bool,
    /// Posizione, nell'albero dei pacchetti, degli strati cifrati incontrati.
    encryption_paths: Vec<Vec<usize>>,
    /// Vero se c'è del contenuto fuori da uno strato cifrato. Condiviso
    /// perché, se l'apertura fallisce, l'aiutante non viene restituito.
    not_encrypted: Rc<RefCell<bool>>,
    signature: SignatureStatus,
    /// Condiviso con chi decifra "a flusso", che puo' leggere il nome
    /// file non appena il pacchetto dei dati letterali e' stato visto.
    filename: Rc<RefCell<Option<String>>>,
}

impl<'a> VerificationHelper for Helper<'a> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(self
            .contacts
            .iter()
            .cloned()
            .chain(std::iter::once(self.identity.clone()))
            .collect())
    }

    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        for layer in structure {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    match result {
                        Ok(GoodChecksum { ka, .. }) => {
                            self.signature = SignatureStatus::Verified(ka.key().fingerprint());
                        }
                        Err(_) => {
                            if self.signature == SignatureStatus::Unsigned {
                                self.signature = SignatureStatus::Unverifiable;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn inspect(&mut self, pp: &PacketParser) -> Result<()> {
        let path = pp.path();
        match pp.packet {
            Packet::SEIP(_) | Packet::AED(_) => {
                self.encryption_paths.push(path.to_vec());
                *self.not_encrypted.borrow_mut() = false;
            }
            // Il contenuto deve stare *dentro* uno strato cifrato, non solo
            // venire dopo: con pacchetti "marker" messi ad arte Sequoia può
            // prendere per interno un contenuto che sta fuori, e consegnarlo
            // prima di accorgersene.
            Packet::Literal(_) => {
                let inside = self
                    .encryption_paths
                    .iter()
                    .any(|layer| path.len() > layer.len() && path.starts_with(layer));
                if !inside {
                    *self.not_encrypted.borrow_mut() = true;
                }
            }
            // Messaggi solo firmati: spesso Sequoia li rifiuta da sé
            // (compressione, firma in chiaro), e va detto il motivo vero.
            Packet::CompressedData(_) | Packet::OnePassSig(_) | Packet::Signature(_)
                if self.encryption_paths.is_empty() =>
            {
                *self.not_encrypted.borrow_mut() = true;
            }
            _ => {}
        }
        if let Packet::Literal(lit) = &pp.packet {
            if let Some(name) = lit.filename() {
                *self.filename.borrow_mut() = Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        Ok(())
    }
}

impl<'a> DecryptionHelper for Helper<'a> {
    fn decrypt<D>(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        mut decrypt: D,
    ) -> Result<Option<Fingerprint>>
    where
        D: FnMut(SymmetricAlgorithm, &SessionKey) -> bool,
    {
        let p = &StandardPolicy::new();
        let secret_keys: Vec<_> = self
            .identity
            .keys()
            .secret()
            .with_policy(p, None)
            .supported()
            .alive()
            .revoked(false)
            .for_storage_encryption()
            .chain(
                self.identity
                    .keys()
                    .secret()
                    .with_policy(p, None)
                    .supported()
                    .alive()
                    .revoked(false)
                    .for_transport_encryption(),
            )
            .collect();

        for pkesk in pkesks {
            for ka in &secret_keys {
                if pkesk.recipient().aliases(ka.key().key_handle()) {
                    *self.found_matching_key.borrow_mut() = true;
                    let mut keypair = ka.key().clone().into_keypair()?;
                    if let Some((algo, session_key)) = pkesk.decrypt(&mut keypair, sym_algo) {
                        if decrypt(algo, &session_key) {
                            self.decrypted = true;
                            return Ok(Some(self.identity.fingerprint()));
                        }
                    }
                }
            }
        }

        Ok(None)
    }
}

/// Errore per un messaggio che la libreria OpenPGP non riesce nemmeno a
/// leggere fino in fondo: tipicamente tagliato, ma può essere anche rovinato.
const INCOMPLETE: &str = "il messaggio sembra incompleto o danneggiato (per esempio tagliato: copia incompleta o scaricamento interrotto)";

/// Su certi messaggi tagliati la libreria OpenPGP va in panico invece di
/// restituire un errore. Qui il panico diventa un errore normale, così
/// chi chiama (e l'interfaccia) lo gestisce come ogni altro messaggio
/// rovinato, compresa la pulizia di quanto già scritto su disco.
///
/// Vale solo con `panic = "unwind"` (vedi `[profile.release]` in Cargo.toml).
/// Un panico nel `consume` di `decrypt_streaming` (codice dell'app, non della
/// libreria) finisce nello stesso errore: i file scritti vengono comunque
/// scartati e nulla resta sul disco, ma il testo è meno preciso. Non si può
/// separare con sicurezza: i panici della libreria avvengono anche mentre
/// `consume` legge il flusso.
fn contain_panics<T>(job: impl FnOnce() -> Result<T>) -> Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
        Ok(result) => result,
        Err(_) => Err(anyhow::anyhow!(INCOMPLETE)),
    }
}

fn decrypt_raw(
    identity: &Cert,
    contacts: &[Cert],
    input: &[u8],
) -> Result<(Vec<u8>, Option<String>, SignatureStatus)> {
    contain_panics(|| decrypt_raw_unguarded(identity, contacts, input))
}

fn decrypt_raw_unguarded(
    identity: &Cert,
    contacts: &[Cert],
    input: &[u8],
) -> Result<(Vec<u8>, Option<String>, SignatureStatus)> {
    let p = &StandardPolicy::new();
    let found_matching_key = Rc::new(RefCell::new(false));
    let not_encrypted = Rc::new(RefCell::new(false));

    let helper = Helper {
        identity,
        contacts,
        found_matching_key: found_matching_key.clone(),
        decrypted: false,
        encryption_paths: Vec::new(),
        not_encrypted: not_encrypted.clone(),
        signature: SignatureStatus::Unsigned,
        filename: Rc::new(RefCell::new(None)),
    };

    let mut decryptor = DecryptorBuilder::from_bytes(input)
        .context("il contenuto non è un messaggio OpenPGP valido, o è danneggiato")?
        .with_policy(p, None, helper)
        .map_err(|_| open_error(*found_matching_key.borrow(), *not_encrypted.borrow()))?;
    if !decryptor.helper_ref().decrypted || *not_encrypted.borrow() {
        anyhow::bail!(NOT_ENCRYPTED);
    }

    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut decryptor, &mut data)
        .context("errore durante la lettura del contenuto decifrato")?;

    let helper = decryptor.into_helper();
    let filename = helper.filename.borrow().clone();
    Ok((data, filename, helper.signature))
}

/// Esito di una decifratura "a flusso" (vedi [`decrypt_streaming`]).
pub struct StreamOutcome<T> {
    /// Quello che ha restituito la funzione che ha consumato il flusso.
    pub value: T,
    /// Nome file incorporato nel messaggio, se c'era.
    pub filename: Option<String>,
    pub signature: SignatureStatus,
}

/// Decifra `input` "a flusso": invece di restituire tutto il contenuto in
/// memoria, passa a `consume` un lettore dei byte decifrati, che puo'
/// copiarli direttamente su file. `consume` riceve anche una funzione
/// per leggere il nome file incorporato (disponibile dopo la lettura dei
/// primi byte).
///
/// Quando `consume` ha finito, il resto del flusso viene letto comunque
/// fino in fondo: e' solo alla fine che il messaggio risulta autenticato
/// (controllo di integrita' e firma), quindi un contenuto manomesso o
/// troncato produce un errore e non viene mai dato per buono. Chi chiama
/// deve perciò considerare il risultato valido solo se questa funzione
/// restituisce `Ok`, e scartare qualunque file scritto in `consume`
/// altrimenti.
pub fn decrypt_streaming<R, T, F>(
    identity: &Cert,
    contacts: &[Cert],
    input: R,
    consume: F,
) -> Result<StreamOutcome<T>>
where
    R: std::io::Read + Send + Sync,
    F: FnOnce(&mut dyn std::io::Read, &dyn Fn() -> Option<String>) -> Result<T>,
{
    contain_panics(|| decrypt_streaming_unguarded(identity, contacts, input, consume))
}

fn decrypt_streaming_unguarded<R, T, F>(
    identity: &Cert,
    contacts: &[Cert],
    input: R,
    consume: F,
) -> Result<StreamOutcome<T>>
where
    R: std::io::Read + Send + Sync,
    F: FnOnce(&mut dyn std::io::Read, &dyn Fn() -> Option<String>) -> Result<T>,
{
    let p = &StandardPolicy::new();
    let found_matching_key = Rc::new(RefCell::new(false));
    let not_encrypted = Rc::new(RefCell::new(false));
    let filename = Rc::new(RefCell::new(None));

    let helper = Helper {
        identity,
        contacts,
        found_matching_key: found_matching_key.clone(),
        decrypted: false,
        encryption_paths: Vec::new(),
        not_encrypted: not_encrypted.clone(),
        signature: SignatureStatus::Unsigned,
        filename: filename.clone(),
    };

    let mut decryptor = DecryptorBuilder::from_reader(input)
        .context("il contenuto non è un messaggio OpenPGP valido, o è danneggiato")?
        .with_policy(p, None, helper)
        .map_err(|_| open_error(*found_matching_key.borrow(), *not_encrypted.borrow()))?;
    if !decryptor.helper_ref().decrypted || *not_encrypted.borrow() {
        anyhow::bail!(NOT_ENCRYPTED);
    }

    let name_reader = {
        let filename = filename.clone();
        move || filename.borrow().clone()
    };
    let value = consume(&mut decryptor, &name_reader)?;

    // Fino in fondo: e' qui che emergono manomissioni e troncamenti.
    std::io::copy(&mut decryptor, &mut std::io::sink())
        .context("errore durante la lettura del contenuto decifrato: il file sembra danneggiato o incompleto")?;

    let helper = decryptor.into_helper();
    let final_name = filename.borrow().clone();
    Ok(StreamOutcome {
        value,
        filename: final_name,
        signature: helper.signature,
    })
}

/// Decifra un contenuto binario (es. un'immagine cifrata), verificando
/// anche l'eventuale firma del mittente. Accetta sia input ASCII
/// armored (.asc) sia binario (.gpg): Sequoia riconosce automaticamente
/// il formato.
pub fn decrypt_bytes(identity: &Cert, contacts: &[Cert], input: &[u8]) -> Result<DecryptedBytes> {
    let (data, filename, signature) = decrypt_raw(identity, contacts, input)?;
    Ok(DecryptedBytes {
        data,
        filename,
        signature,
    })
}

/// Decifra un messaggio di testo ASCII-armored, verificando anche
/// l'eventuale firma del mittente. `contacts` è l'elenco delle chiavi
/// pubbliche note (la rubrica), usato per verificare le firme.
pub fn decrypt(identity: &Cert, contacts: &[Cert], armored: &str) -> Result<DecryptedMessage> {
    let (data, _filename, signature) = decrypt_raw(identity, contacts, armored.as_bytes())?;
    let plaintext =
        String::from_utf8(data).context("il contenuto decifrato non è testo leggibile")?;
    Ok(DecryptedMessage {
        plaintext,
        signature,
    })
}
