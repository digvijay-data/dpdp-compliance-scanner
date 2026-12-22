"""Word lists that train the person-name model. The held-out lists live in eval/names_heldout.py and never enter here."""

FIRST = """aarav aditi aditya ajay akash akhil alok amit amrita anand ananya aniket anil anita anjali ankit ankita anuj
anupam aparna archana arjun arun aruna arvind asha ashish ashok ashwin avinash ayesha balaji bhavna bharat bhaskar chandan
charu chetan chitra deepa deepak deepika dev devendra dhruv dilip dinesh divya farhan farida fatima gaurav gauri gayatri
geeta girish gita gopal govind gurpreet hari harish harpreet harsh hemant himanshu imran indira irfan ishaan ishita jagdish
jasmine jaspreet jatin jaya jayant jitendra joseph jyoti kabir kailash kajal kamal kamala karan karthik kartik kavita kavya
keshav khushi kiran kishore komal krishna kritika kumar kunal lakshmi lalit lata laxmi leela madhav madhu madhuri mahesh
mala manish manisha manjeet manju manoj mary meena meera megha mehul mohammed mohan mohit mukesh mukta nandini narayan
naresh naveen navneet neelam neeraj neha nidhi nikhil nikita nilesh nisha nitin nitya om padma pallavi pankaj parth
parveen pawan payal pooja prabhu pradeep prakash pramod pranav prasad prashant prateek praveen preeti prem priya priyanka
rachna radha raghav rahul raj raja rajat rajeev rajendra rajesh rajiv rakesh ram ramesh rani ranjit rashmi ravi reena rekha
renu riya rohan rohit ruchi rupa sachin sahil salman sameer sandeep sangeeta sanjay sanjeev santosh sarita sarla satish
saurabh savita seema shabnam shalini shankar shanti sharad shashi shilpa shivam shobha shreya shruti shubham shweta simran
sita smita sneha sonal sonia srinivas subhash sudha sudhir suman sumit sunil sunita suraj suresh surbhi sushil swati tanvi
tara tarun tejas thomas uday uma umesh usha vaibhav vandana varun vasudha venkatesh vidya vijay vikas vikram vimal vinay
vineet vinod vipin vishal vivek yash yogesh yusuf zainab zoya aakash aarti abdul abhay abhijit abhishek achal aishwarya akansha akbar alisha ameya amar amruta anirban
anjana ankur anshul anushka apurva arpit arif asif babita balraj bhagwan bhanu bhupesh bimal bindu chandra chirag daksh damini
darshana dayanand debashish devansh devika_ dhananjay diksha dipak durga esha faisal feroz ganesh gayathri gitanjali gokul gulshan
gurdeep hanuman hema hitesh inder irshad ishwar jagan jamal janaki javed jeevan jitesh juhi jugal kalyan kamlesh kanchan kapil
karuna kashish kaushal kiara krupa kuldeep kusum lakhan latika lokendra madhukar mahendra mahima malini mamta manav mandira mansi
mayur minal mithun mona monika mridul mudit muskan nagesh nalini nanda narendra natasha navya nazia neeta nidhin niharika niraj
nupur palak parag parul pavitra payel poonam prabhat pratibha pratik priti pulkit puneet radhika rafiq raghuveer rahim rajan
rajani rajni ramya rashid ratan raveena reshma riddhi rishabh rishi ritesh ritu robin roopa rukhsana rupali rupesh sagarika
saira sakshi salim sanchit sandip sanika sapna sarika sejal shahid shailesh shakti shantanu sharda sheetal shekhar shikha shirin
shoaib shrikant shyam siddhi simmi snehal somnath soumya subodh sudheer sujata sukanya sulekha sultana supriya surekha surendra
swapnil tanmay tanya tapan trisha tulsi ujjwal upendra urvashi vandit vanita varsha veena venkat vibha vijaya vikrant vimala
vinita vishnu waseem yashoda yuvraj zakir""".replace("devika_ ", "").split()

LAST = """agarwal aggarwal ahmed ali ansari arora bajaj banerjee bansal basu bhat bhatia bhatt bhattacharya bose chatterjee
chaturvedi chauhan chawla chopra choudhary chowdhury das dasgupta deshmukh deshpande devi dixit dubey dutta fernandes gandhi
garg george ghosh gill gowda goyal gupta hegde hussain iyengar iyer jadhav jain jha joshi kadam kamath kapoor kaul kaur khan
khanna kohli kulkarni kumari lal mahajan malhotra malik mathew mehra mehta menon mishra mittal modi mohanty mukherjee
murthy nair naidu narang nayak ojha pandey pandit parekh parmar patel pathak patil patnaik pawar pillai prabhu puri qureshi
rajput ranganathan rao rastogi rathore rawat reddy roy sahoo sahu saini sarkar sawant saxena sen sengupta seth sethi shah
shaikh sharma shenoy shetty shinde shukla sidhu singh singhal sinha solanki soni srivastava subramaniam subramanian swamy
tandon thakur thapar tiwari tripathi trivedi tyagi upadhyay varma venkataraman verma vyas wagh yadav abraham achar anand apte awasthi bafna bagchi bajpai balakrishnan bandyopadhyay barot bhagat bhalla bhasin
bhide bisht borkar chakraborty chandra chaudhary cherian chitnis choksi dave deol deka deo dhawan dixit doshi_ dsouza dhar
duggal gadkari gaur gogoi gulati gupte harikrishnan hooda inamdar jaitley jayaraman johar jindal kakkar kalra kannan kapadia
karnik kelkar khatri khosla krishnamurthy krishnan kurien lohia luthra mahapatra majumdar manchanda mane mangeshkar marathe
mascarenhas mehrotra misra mohite mondal more munshi nadar nagarajan nagpal nanda narayanan natarajan nehra nigam pal panda
pandya panicker parikh pathan pereira pillay pradeep prajapati purohit raghavan raina_ rajagopal raman ramachandran rane
rangarajan ranade rathi ravindran salunkhe sampath sanyal sathe satpathy seshadri sharda shastri shenoi shirke sikka sundaram
suri swaminathan taneja tata_ tendulkar tharakan tomar unnikrishnan vaswani venkatesan vohra wadhwa wadia yagnik""".split()
LAST = [w for w in LAST if not w.endswith("_")]

# Things that are capitalised like names but are not people
OTHER = """mumbai delhi bengaluru bangalore hyderabad chennai kolkata pune jaipur lucknow kanpur nagpur indore bhopal patna
vadodara ludhiana agra nashik faridabad meerut rajkot varanasi srinagar aurangabad dhanbad amritsar allahabad ranchi howrah
coimbatore jabalpur gwalior vijayawada jodhpur madurai raipur kota guwahati chandigarh solapur mysuru noida gurugram thane
india bharat maharashtra karnataka kerala gujarat rajasthan punjab haryana bihar odisha assam telangana goa tamil nadu
uttar madhya pradesh andhra bengal himachal jharkhand monday tuesday wednesday thursday friday saturday sunday january
february march april june july august september october november december invoice order customer product payment delivery
address account support ticket report section schedule table total amount quantity price discount bank branch state central
government ministry department company limited private services solutions technologies industries enterprises traders stores
market road street nagar colony sector block tower apartment floor building phase park garden temple school college university
hospital clinic medical health insurance policy premium claim data protection board privacy notice consent manager director
officer engineer analyst executive assistant senior junior head team group office regional national international digital
online mobile phone number email website application system server database python google amazon microsoft flipkart paytm
whatsapp samsung apple tata reliance infosys wipro hdfc icici axis kotak maruti hero bajaj honda parle britannia nestle
basmati rice paneer masala turmeric chilli atta flour organic honey ghee butter milk tea coffee sugar salt biscuit pickle
green red blue black white yellow gold silver premium classic fresh pure natural special deluxe express super mega ultra
please thank dear regards hello hi good morning evening welcome confirm update status pending approved rejected complete
new old first second last next previous all any other this that these those the for from with your our their when where what
diwali holi eid pongal onam navratri christmas festival offer sale coupon cashback refund return exchange warranty shipping
income tax goods service financial year quarter monthly weekly annual summary details description category type code key
laptop charger headphone keyboard monitor printer cable battery adapter speaker camera router tablet watch bag shoes shirt
high low medium critical normal error warning info debug request response success failed timeout session token user admin
kirana wholesale retail logistics warehouse dispatch courier tracking agreement contract employee employer salary payroll
terms conditions subject reference date time signature authorised verified document certificate licence registration
metformin paracetamol insulin tablet syrup capsule vitamin protein hall hotel lodge inn plaza mall centre center complex arcade bhavan bhawan house villa
airport junction terminal bridge river lake hill beach fort palace museum library theatre cinema stadium ground club society
association foundation trust council committee commission authority agency bureau court police fire station post union federation
meeting agenda minutes project plan task budget forecast revenue profit loss margin growth target strategy review feedback
survey training workshop webinar conference event session interview onboarding leave attendance holiday shift overtime bonus
north south east west upper lower inner outer main cross first second third fourth left right front back top bottom
one two three four five six seven eight nine ten hundred thousand lakh crore million billion percent rupees rupee paise
water electricity gas internet broadband recharge bill meter connection plan pack booster streaming music movie video game
car bike scooter truck bus train flight taxi auto cycle tyre engine petrol diesel fuel service insurance permit
wheat maize barley cotton jute sugarcane onion potato tomato mango banana apple grapes lemon ginger garlic coriander cumin
doctor nurse patient ward surgery diagnosis treatment medicine pharmacy laboratory blood sugar pressure test scan discharge
teacher student class exam result marks grade admission semester course lecture tutorial assignment project degree diploma
security alert password verify login logout reset change delete create read write open close start stop pause resume
could would should must may might can will shall have has had been being are was were not but and also only just very
kindly regarding enclosed attached above below herewith forward request urgent important immediate final revised draft copy
sir madam customer client vendor supplier buyer seller partner director chairman secretary treasurer president governor
guest visitor driver guard cleaner cook helper supervisor resident tenant owner landlord applicant nominee spouse husband wife
hindi english tamil telugu marathi bengali urdu gujarati kannada malayalam punjabi sanskrit indian asian european american""".split()
