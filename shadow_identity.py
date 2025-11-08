import requests
import concurrent.futures
import matplotlib.pyplot as plt
from collections import Counter
import json

# دالة فحص تسريبات البريد الإلكتروني (HIBP)
def check_email_breaches(email_address):
    """
    Checks the email against the Have I Been Pwned API for data breaches.
    """
    API_URL = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email_address}"
    headers = {
        # يجب تحديد User-Agent لتقبل API الاتصال
        'User-Agent': 'ShadowIdentity-Security-Project'
    }

    print(f"\n[🕵️‍♀️] Searching for data breaches for email: {email_address}...")
    
    try:
        response = requests.get(API_URL, headers=headers)
        
        if response.status_code == 200:
            breaches = response.json()
            print("[🚨] ALERT! Data breaches found in the following websites:")
            return breaches
        
        elif response.status_code == 404:
            print("[🔒] Congratulations! This email was not found in any known breaches.")
            return None
        
        else:
            print(f"[🛑] An error occurred during the check: Status Code {response.status_code}.")
            return None
            
    except requests.exceptions.RequestException as e:
        print(f"[🌐❌] Failed to connect to the internet or server: {e}")
        return None


# دالة فحص وجود اسم المستخدم في مواقع التواصل الاجتماعي (بشكل متزامن)
def check_social_presence(username):
    """
    Concurrently checks for the presence of the username on major social platforms.
    """
    social_sites = {
        "Instagram": "https://www.instagram.com/{}/",
        "GitHub": "https://github.com/{}",
        "Twitter": "https://x.com/{}/",
        "LinkedIn": "https://www.linkedin.com/in/{}/", 
        "Reddit": "https://www.reddit.com/user/{}/",
        "Pinterest": "https://www.pinterest.com/{}/"
    }
    
    found_accounts = []
    print(f"\n[👥] Running quick search for username '{username}' on social networks...")
    
    # دالة فرعية تقوم بعملية الفحص لموقع واحد
    def check_site(site, url_template):
        profile_url = url_template.format(username)
        try:
            # محاولة الوصول للرابط
            response = requests.get(profile_url, timeout=5) 
            return site, response.status_code
        except requests.exceptions.RequestException:
            return site, 0 # كود 0 للإشارة إلى فشل الاتصال

    # استخدام ThreadPoolExecutor لتشغيل الفحص بالتوازي
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        # إرسال مهمة الفحص لكل موقع للتشغيل المتزامن
        future_to_site = {executor.submit(check_site, site, url_template): site 
                          for site, url_template in social_sites.items()}
        
        # جمع النتائج بعد الانتهاء
        for future in concurrent.futures.as_completed(future_to_site):
            site, status_code = future.result()
            
            if status_code == 200:
                found_accounts.append(site)
                print(f"  - [✅] Account found on: {site}")
            elif status_code == 0:
                 print(f"  - [🌐❌] Connection failed for {site} (Skipping).")
            else:
                print(f"  - [❌] No account found on: {site}")

    return found_accounts

# --- الجزء الرئيسي لتشغيل البرنامج ---

if __name__ == "__main__":
    
    # 1. طلب الإدخال
    user_email = input("Enter the email address to check: ")
    username = input("Enter the common username associated with the email: ")
    
    print("\n" + "="*50)
    print("      *** Shadow Identity Cyber Security Report ***")
    print("="*50)

    # 2. استدعاء دالة فحص التسريبات
    breach_results = check_email_breaches(user_email)
    
    if breach_results:
        print("\n--- [🚨] Discovered Data Breaches ---")
        for breach in breach_results:
            print(f"- Compromised Site: {breach['Title']}")
            print(f"  Breach Date: {breach['BreachDate']}")
            print(f"  Leaked Data Types: {', '.join(breach.get('DataClasses', []))}")
        print("-" * 35)

    # 3. استدعاء دالة فحص الشبكات الاجتماعية
    social_results = check_social_presence(username)
    
    if social_results:
        print("\n--- [👥] Shadow Identity on Social Networks ---")
        print(f"Accounts found for '{username}' on the following platforms: {', '.join(social_results)}")
        print("-" * 35)
    else:
        print(f"\n[🔒] No known shadow accounts found for username '{username}'.")
        
        
    # 4. الرسوم البيانية (فقط إذا كانت هناك نتائج تسريب)
    if breach_results:
        try:
            # استخراج أنواع البيانات المسربة وتجميعها 
            all_data_classes = []
            for breach in breach_results:
                all_data_classes.extend(breach.get('DataClasses', []))
            
            data_counts = Counter(all_data_classes)
            
            if data_counts:
                # إنشاء الرسم البياني الدائري (Pie Chart)
                plt.figure(figsize=(8, 8))
                
                plt.pie(data_counts.values(), 
                        labels=[f'{k} ({v})' for k, v in data_counts.items()], 
                        autopct='%1.1f%%', 
                        startangle=140)
                
                plt.title(f'Distribution of Compromised Data Types ({len(breach_results)} breaches)', fontsize=16)
                plt.axis('equal') 
                
                plt.show() # لعرض الرسم البياني للمستخدم

        except Exception as e:
            # رسالة خطأ بالإنجليزية إذا تعذر عرض الرسم البياني
            print(f" [⚠️] Could not display chart (Error: {e}).")
    
    print("\n" + "="*50)