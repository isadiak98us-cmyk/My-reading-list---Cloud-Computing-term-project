// Configuration Cognito
const poolData = {
    UserPoolId: CONFIG.userPoolId,
    ClientId: CONFIG.clientId
};

const userPool = new AmazonCognitoIdentity.CognitoUserPool(poolData);
let currentUser = null;
let currentToken = null;
let currentEditNoteId = null;
let allBooks = []; // Stocker tous les livres pour le filtrage

// Client Secret (si nécessaire)
const CLIENT_SECRET = CONFIG.clientSecret || '';

// Fonction pour calculer le SECRET_HASH (si client secret existe)
async function calculateSecretHash(username) {
    if (!CLIENT_SECRET) return null;
    
    const message = username + CONFIG.clientId;
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        'raw',
        encoder.encode(CLIENT_SECRET),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const signature = await crypto.subtle.sign(
        'HMAC',
        key,
        encoder.encode(message)
    );
    return btoa(String.fromCharCode(...new Uint8Array(signature)));
}

// Vérifier si l'utilisateur est déjà connecté
function checkAuth() {
    currentUser = userPool.getCurrentUser();
    if (currentUser) {
        currentUser.getSession((err, session) => {
            if (err) {
                showAuth();
                return;
            }
            if (session.isValid()) {
                currentToken = session.getIdToken().getJwtToken();
                showApp();
                loadNotes();
            } else {
                showAuth();
            }
        });
    } else {
        showAuth();
    }
}

// Afficher la section d'authentification
function showAuth() {
    document.getElementById('auth-section').style.display = 'flex';
    document.getElementById('app-section').style.display = 'none';
}

// Afficher l'application
function showApp() {
    document.getElementById('auth-section').style.display = 'none';
    document.getElementById('app-section').style.display = 'block';
}

// Basculer entre connexion et inscription
function showSignup() {
    document.getElementById('login-form').style.display = 'none';
    document.getElementById('signup-form').style.display = 'block';
}

function showLogin() {
    document.getElementById('signup-form').style.display = 'none';
    document.getElementById('login-form').style.display = 'block';
}

// Inscription
async function signup() {
    const email = document.getElementById('signup-email').value;
    const password = document.getElementById('signup-password').value;
    
    if (!email || !password) {
        alert('Please fill in all fields');
        return;
    }
    
    try {
        if (CLIENT_SECRET) {
            // Avec Secret Hash
            const secretHash = await calculateSecretHash(email);
            const params = {
                ClientId: CONFIG.clientId,
                Username: email,
                Password: password,
                SecretHash: secretHash,
                UserAttributes: [{ Name: 'email', Value: email }]
            };
            
            const response = await fetch(`https://cognito-idp.${CONFIG.region}.amazonaws.com/`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-amz-json-1.1',
                    'X-Amz-Target': 'AWSCognitoIdentityProviderService.SignUp'
                },
                body: JSON.stringify(params)
            });
            
            const data = await response.json();
            if (response.ok) {
                alert('Registration successful! You can now login.');
                showLogin();
            } else {
                alert('Registration error: ' + (data.message || data.__type));
            }
        } else {
            // Sans Secret Hash
            const attributeList = [
                new AmazonCognitoIdentity.CognitoUserAttribute({ Name: 'email', Value: email })
            ];
            
            userPool.signUp(email, password, attributeList, null, (err, result) => {
                if (err) {
                    alert('Registration error: ' + err.message);
                    return;
                }
                alert('Registration successful! You can now login.');
                showLogin();
            });
        }
    } catch (error) {
        alert('Registration error: ' + error.message);
    }
}

// Connexion
async function login() {
    const email = document.getElementById('login-email').value;
    const password = document.getElementById('login-password').value;
    
    if (!email || !password) {
        alert('Please fill in all fields');
        return;
    }
    
    try {
        if (CLIENT_SECRET) {
            // Avec Secret Hash
            const secretHash = await calculateSecretHash(email);
            const params = {
                AuthFlow: 'USER_PASSWORD_AUTH',
                ClientId: CONFIG.clientId,
                AuthParameters: {
                    USERNAME: email,
                    PASSWORD: password,
                    SECRET_HASH: secretHash
                }
            };
            
            const response = await fetch(`https://cognito-idp.${CONFIG.region}.amazonaws.com/`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-amz-json-1.1',
                    'X-Amz-Target': 'AWSCognitoIdentityProviderService.InitiateAuth'
                },
                body: JSON.stringify(params)
            });
            
            const data = await response.json();
            if (response.ok && data.AuthenticationResult) {
                currentToken = data.AuthenticationResult.IdToken;
                currentUser = {
                    username: email,
                    signOut: () => {
                        currentToken = null;
                        currentUser = null;
                    }
                };
                showApp();
                loadNotes();
            } else {
                alert('Login error: ' + (data.message || data.__type || 'Invalid credentials'));
            }
        } else {
            // Sans Secret Hash
            const authenticationData = {
                Username: email,
                Password: password
            };
            const authenticationDetails = new AmazonCognitoIdentity.AuthenticationDetails(authenticationData);
            const userData = {
                Username: email,
                Pool: userPool
            };
            const cognitoUser = new AmazonCognitoIdentity.CognitoUser(userData);
            
            cognitoUser.authenticateUser(authenticationDetails, {
                onSuccess: (result) => {
                    currentToken = result.getIdToken().getJwtToken();
                    currentUser = cognitoUser;
                    showApp();
                    loadNotes();
                },
                onFailure: (err) => {
                    alert('Login error: ' + err.message);
                }
            });
        }
    } catch (error) {
        alert('Login error: ' + error.message);
    }
}

// Déconnexion
function logout() {
    if (currentUser) {
        currentUser.signOut();
    }
    currentUser = null;
    currentToken = null;
    allBooks = [];
    showAuth();
}

// Créer un livre (utilise les champs de book)
async function createNote() {
    const title = document.getElementById('note-title').value;
    const author = document.getElementById('book-author').value;
    const status = document.getElementById('book-status').value;
    const rating = document.getElementById('book-rating').value;
    const notes = document.getElementById('note-content').value;
    
    if (!title || !author) {
        alert('Please fill in book title and author');
        return;
    }
    
    // On combine tout dans "content" pour le backend
    const content = JSON.stringify({
        author: author,
        status: status,
        rating: rating,
        notes: notes
    });
    
    try {
        const response = await fetch(`${CONFIG.apiUrl}/notes`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': currentToken
            },
            body: JSON.stringify({ title, content })
        });
        
        if (response.ok) {
            document.getElementById('note-title').value = '';
            document.getElementById('book-author').value = '';
            document.getElementById('book-status').value = '📖 To Read';
            document.getElementById('book-rating').value = '';
            document.getElementById('note-content').value = '';
            loadNotes();
        } else {
            alert('Error adding book');
        }
    } catch (error) {
        console.error('Error:', error);
        alert('API connection error');
    }
}

// Charger tous les livres
async function loadNotes() {
    try {
        const response = await fetch(`${CONFIG.apiUrl}/notes`, {
            method: 'GET',
            headers: {
                'Authorization': currentToken
            }
        });
        
        const data = await response.json();
        allBooks = data.notes || [];
        displayNotes(allBooks);
    } catch (error) {
        console.error('Error:', error);
    }
}

// Filtrer les livres par statut
function filterBooks(status) {
    // Mettre à jour les boutons actifs
    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.classList.remove('active');
        if (btn.getAttribute('data-filter') === status) {
            btn.classList.add('active');
        }
    });
    
    // Filtrer et afficher
    if (status === 'all') {
        displayNotes(allBooks);
    } else {
        const filtered = allBooks.filter(book => {
            try {
                const bookData = JSON.parse(book.content);
                return bookData.status === status;
            } catch {
                return false;
            }
        });
        displayNotes(filtered);
    }
}

// Afficher les livres
function displayNotes(books) {
    const container = document.getElementById('notes-container');
    
    if (!books || books.length === 0) {
        container.innerHTML = '<p style="text-align:center; color:#8b7355; padding: 40px;">No books in your library yet. Start by adding your first book!</p>';
        return;
    }
    
    container.innerHTML = books.map(book => {
        let bookData;
        try {
            bookData = JSON.parse(book.content);
        } catch {
            bookData = {
                author: 'Unknown',
                status: '📖 To Read',
                rating: '',
                notes: book.content
            };
        }
        
        return `
        <div class="note-card">
            <div class="note-title">${escapeHtml(book.title)}</div>
            <div class="book-meta">
                <span class="book-author">by ${escapeHtml(bookData.author)}</span>
                <span class="book-status">${escapeHtml(bookData.status)}</span>
                ${bookData.rating ? `<span class="book-rating">${escapeHtml(bookData.rating)}</span>` : ''}
            </div>
            ${bookData.notes ? `<div class="note-content">${escapeHtml(bookData.notes)}</div>` : ''}
            <div class="note-date">Added: ${new Date(book.createdAt).toLocaleDateString('en-US', { 
                year: 'numeric', 
                month: 'long', 
                day: 'numeric' 
            })}</div>
            <button onclick="openEditModal('${book.noteId}', '${escapeHtml(book.title)}', '${escapeHtml(book.content)}')" class="btn-warning">Edit</button>
            <button onclick="deleteNote('${book.noteId}')" class="btn-danger">Delete</button>
        </div>
    `;
    }).join('');
}

// Ouvrir le modal de modification
function openEditModal(noteId, title, content) {
    currentEditNoteId = noteId;
    
    let bookData;
    try {
        bookData = JSON.parse(unescapeHtml(content));
    } catch {
        bookData = {
            author: '',
            status: '📖 To Read',
            rating: '',
            notes: content
        };
    }
    
    document.getElementById('edit-title').value = unescapeHtml(title);
    document.getElementById('edit-author').value = bookData.author || '';
    document.getElementById('edit-status').value = bookData.status || '📖 To Read';
    document.getElementById('edit-rating').value = bookData.rating || '';
    document.getElementById('edit-content').value = bookData.notes || '';
    document.getElementById('edit-modal').style.display = 'block';
}

// Fermer le modal
function closeEditModal() {
    document.getElementById('edit-modal').style.display = 'none';
    currentEditNoteId = null;
}

// Sauvegarder les modifications
async function saveEdit() {
    const title = document.getElementById('edit-title').value;
    const author = document.getElementById('edit-author').value;
    const status = document.getElementById('edit-status').value;
    const rating = document.getElementById('edit-rating').value;
    const notes = document.getElementById('edit-content').value;

    if (!title || !author) {
        alert('Title and author cannot be empty');
        return;
    }
    
    const content = JSON.stringify({
        author: author,
        status: status,
        rating: rating,
        notes: notes
    });

    try {
        // Utiliser l'URL avec /{id}
        const response = await fetch(`${CONFIG.apiUrl}/notes/${currentEditNoteId}`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': currentToken
            },
            body: JSON.stringify({
                title: title,
                content: content
            })
        });

        if (response.ok) {
            closeEditModal();
            loadNotes();
        } else {
            const errorText = await response.text();
            console.error('PUT Error:', errorText);
            alert('Error updating book');
        }
    } catch (error) {
        console.error('Error:', error);
        alert('API connection error');
    }
}

// Supprimer un livre
async function deleteNote(noteId) {
    if (!confirm('Are you sure you want to remove this book from your library?')) {
        return;
    }

    try {
        // Utiliser l'URL avec /{id}
        const response = await fetch(`${CONFIG.apiUrl}/notes/${noteId}`, {
            method: 'DELETE',
            headers: {
                'Authorization': currentToken
            }
        });

        if (response.ok) {
            loadNotes();
        } else {
            const errorText = await response.text();
            console.error('DELETE Error:', errorText);
            alert('Error deleting book');
        }
    } catch (error) {
        console.error('Error:', error);
        alert('API connection error');
    }
}

// Fonctions utilitaires pour échapper le HTML
function escapeHtml(text) {
    if (!text) return '';
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return String(text).replace(/[&<>"']/g, m => map[m]);
}

function unescapeHtml(text) {
    if (!text) return '';
    const map = {
        '&amp;': '&',
        '&lt;': '<',
        '&gt;': '>',
        '&quot;': '"',
        '&#039;': "'"
    };
    return String(text).replace(/&amp;|&lt;|&gt;|&quot;|&#039;/g, m => map[m]);
}

// Vérifier l'authentification au chargement de la page
window.onload = checkAuth;